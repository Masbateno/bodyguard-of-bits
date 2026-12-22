"""v0.51.0 — the kernel in bob --manage-config (asked by the user, 12
December 2026: "la gestion des noyaux avec les fichiers de configuration en
plus"): its menu (1 the files, 2 the settings, 3 the modules, 4 the kernels
installed), each setting beside the value the kernel holds now and the files
that set it at boot, each module beside its state; their panels and the
assisted edits of BOB's two files. The engines are bob/sysctl_knowledge.py
and bob/modprobe_knowledge.py; the kernels installed, bob/tui/kernels.py.

Like every module under bob/tui, this one never imports curses at top level.
"""

from __future__ import annotations

from bob.tui import _keys

_MENU_ITEMS = ("files", "sysctl", "modules", "kernels")
_MENU_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.pick(len(_MENU_ITEMS)), _keys.HELP) + _keys.NESTED_EXIT
_SYSCTL_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.ASSIST, _keys.HELP) + _keys.NESTED_EXIT
_MODULES_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.labelled(_keys.ASSIST, "module"), _keys.HELP) \
    + _keys.NESTED_EXIT
_PANEL_KEYS = _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT
_FORM_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.FIELD_REMOVE, _keys.labelled(_keys.KNOWLEDGE, "setting"),
                                 _keys.FORM_WRITE, _keys.HELP) + _keys.NESTED_EXIT
_REVIEW_KEYS = (_keys.CONFIRM,) + _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT
_RESULT_KEYS = _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT

_UNSET = object()


def _title(t, *parts: str) -> str:
    from bob.tui.config import _title as config_title
    return config_title(t, t("config_files.tool.kernel"), *parts)


def _account() -> str:
    import os
    import pwd
    return pwd.getpwuid(os.getuid()).pw_name


def _findings(t) -> list:
    from bob import config_files as C
    try:
        return list(C.findings("kernel", t))
    except Exception:       # noqa: BLE001 — a check that fails here leaves its part empty, said by no finding
        return []


def bob_file(kind: str):
    """BOB's own file of *kind* (sysctl, modprobe) as config_files lists it."""
    from bob import config_files as C
    return next((f for f in C.files("kernel") if f.role == "bob" and f.kind == kind), None)


def _text_of(f) -> "str | None":
    from bob import config_files as C
    if f is None:
        return None
    if f.state == "absent":
        return ""
    try:
        return C.read_text(f)
    except C.ConfigError:
        return None


# --------------------------------------------------------------------------
# The menu
# --------------------------------------------------------------------------

def menu_rows(t, readable: int) -> "list[tuple[str, str]]":
    from bob import modprobe_knowledge as MK
    from bob import sysctl_knowledge as SK
    return [(f"  1  📄 {t('kernel_ui.menu.files')} — {t('config_ui.home_files', count=readable)}", "body"),
            (f"  2  ⚙ {t('kernel_ui.menu.sysctl')} — {t('kernel_ui.menu_sysctl_count', count=len(SK.settings()))}",
             "body"),
            (f"  3  🧩 {t('kernel_ui.menu.modules')} — {t('kernel_ui.menu_modules_count', count=len(MK.MODULES))}",
             "body"),
            (f"  4  🐧 {t('kernel_ui.menu.kernels')} — {t('kernel_ui.menu_kernels')}", "body")]


def menu(stdscr, curses, t, has_color, files_screen) -> str:
    """The kernel's entry: 1 its files (the screen of every tool), 2 its
    settings, 3 its modules, 4 the kernels installed."""
    from bob import config_files as C
    from bob.tui import _help
    from bob.tui import fixlog as _fl
    cursor, status = 0, ""
    while True:
        readable = sum(1 for f in C.files("kernel") if f.state == "readable")
        _fl._draw(stdscr, curses, t, _title(t), menu_rows(t, readable), _MENU_KEYS, has_color, 0, cursor, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _MENU_KEYS)
        if _help.handled(act, stdscr, curses, t, has_color, "kernel_menu"):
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
            elif item == "sysctl":
                status = sysctl_list(stdscr, curses, t, has_color)
            elif item == "modules":
                status = modules_list(stdscr, curses, t, has_color)
            else:
                from bob.tui import kernels
                status = kernels.screen(stdscr, curses, t, has_color)


# --------------------------------------------------------------------------
# The settings (sysctl)
# --------------------------------------------------------------------------

def now_text(t, now) -> str:
    if now.state == "value":
        return now.value
    return t(f"kernel_ui.now.{now.state}")


def boot_text(t, lines) -> str:
    return lines[-1].value if lines else t("kernel_ui.boot_none")


def _where(t, lines) -> str:
    return f"← {lines[-1].path}:{lines[-1].number}" if lines else ""


def sysctl_rows(t, b, tones: "dict | None" = None) -> "tuple[list, list]":
    """(rows, the setting behind each selectable row), by group, in columns:
    the value now in the colour of the audit's verdict, the value the files
    give at boot, the line that gives it."""
    from bob import sysctl_knowledge as SK
    from bob import _columns
    from bob._columns import Cell, Row
    rows: list = []
    kinds: "list[str]" = []
    picks = []
    n = 0
    for group in SK.GROUPS:
        here = [s for s in SK.settings() if s.group == group]
        rows.append(("  " + t(f"kernel_ui.group.{group}"), "title"))
        for s in here:
            n += 1
            now = SK.measure(s)
            lines = SK.lines_of(s, b)
            tone = (tones or {}).get(s.key) if now.state == "value" else None
            drift = now.state == "value" and lines and not SK.same(now.value, lines[-1].value)
            kinds.append("warn" if drift else "body")
            rows.append(Row(f"  {n:>2}  {s.name}", (Cell(t("kernel_ui.col_now"), now_text(t, now), tone),
                                                    Cell(t("kernel_ui.col_boot"), boot_text(t, lines))),
                            _where(t, lines)))
            picks.append(s)
        rows.append(("", "body"))
    laid = iter(kinds)
    return [(text, next(laid)) if kind == "body" and text[2:6].strip().isdigit() else (text, kind)
            for text, kind in _columns.laid(rows)], picks


def verdicts(t, found) -> "dict[str, str | None]":
    from bob import config_files as C
    from bob import sysctl_knowledge as SK
    return {s.key: C.verdict(found, s.findings) if s.findings else None for s in SK.settings()}


def boot_lines(t, b) -> "list[tuple[str, str]]":
    """What of the boot files was not read, and whether /etc/sysctl.conf is."""
    out = [("  " + t("kernel_ui.unread", path=p, account=_account()), "warn") for p in b.unread]
    from bob import sysctl_knowledge as SK
    if SK.SYSCTL_CONF.exists() and not b.sysctl_conf_read:
        out.append(("  " + t("kernel_ui.sysctl_conf_not_read"), "info"))
    return out


def sysctl_list(stdscr, curses, t, has_color) -> str:
    """Every setting of the base, its value now and at boot; Enter its
    panel, a the assisted edit of BOB's file."""
    from bob import sysctl_knowledge as SK
    from bob.tui import apt_knowledge as AK
    state: dict = {}

    def load():
        state["boot"] = SK.boot()
        state["found"] = _findings(t)
        state["tones"] = verdicts(t, state["found"])

    title = _title(t, t("kernel_ui.menu.sysctl"))
    load()

    def head():
        return [("  " + t("kernel_ui.sysctl_intro"), "info")] + boot_lines(t, state["boot"]) + [("", "body")]

    def rows_of():
        return sysctl_rows(t, state["boot"], state["tones"])

    def on_act(act, s):
        if act == _keys.SELECT and s is not None:
            return sysctl_show(stdscr, curses, t, has_color, s, b=state["boot"], found=state["found"]), False
        if act == _keys.ASSIST:
            got = sysctl_assist(stdscr, curses, t, has_color)
            if got:
                load()
            return got, bool(got)
        return "", False

    def wait(*_a):
        return None
    return AK._list_loop(stdscr, curses, t, has_color, title, head, rows_of, _SYSCTL_KEYS, on_act,
                         topic="kernel_sysctl", wait=wait)


def sysctl_panel(t, s, b, line=None, findings: "list" = ()) -> "list[tuple[str, str]]":
    """A setting's panel: the kernel's documentation, then the value now and
    every boot line that sets it. *line*: (path, number) it was opened on."""
    from bob import sysctl_knowledge as SK
    out: "list[tuple[str, str]]" = [(f"  {s.name} — {t('kernel_ui.group.' + s.group)}", "title"), ("", "body"),
                                    ("  " + t("kernel_ui.head_doc"), "title")]
    for part, kind in (("what", "body"), ("why", "body"), ("danger", "warn")):
        out.append((f"  {t('kernel_ui.label.' + part)} {t(s.text_key(part))}", kind))
    if s.values:
        out.append((f"  {t('kernel_ui.label.values')} {', '.join(s.values)}", "body"))
    out += [("", "body"), ("  " + t("kernel_ui.head_measured", account=_account()), "title")]
    now = SK.measure(s)
    out.append(("  " + t("kernel_ui.now_line", value=now_text(t, now)), "body"))
    lines = SK.lines_of(s, b)
    out.append(("  " + t("kernel_ui.boot_head"), "body"))
    for ln in lines:
        mark = "▶" if line is not None and (ln.path, ln.number) == line else " "
        out.append((f"    {mark} {ln.path}:{ln.number}  {ln.name} = {ln.value}", "verbatim"))
        if ln is lines[-1]:
            out.append(("        " + t("kernel_ui.state.wins"), "body"))
        else:
            out.append(("        " + t("kernel_ui.state.replaced", where=f"{lines[-1].path}:{lines[-1].number}"),
                        "warn"))
    if not lines:
        out.append(("      " + t("kernel_ui.set_by_none"), "info"))
    for ln in SK.patterns_of(s, b):
        out.append((f"      {ln.path}:{ln.number}  {ln.name} = {ln.value}", "verbatim"))
        out.append(("        " + t("kernel_ui.pattern_line"), "info"))
    if now.state == "value" and lines and not SK.same(now.value, lines[-1].value):
        out.append(("  " + t("kernel_ui.drift", now=now.value, boot=lines[-1].value), "alert"))
    out += boot_lines(t, b)
    if line is not None and not any((ln.path, ln.number) == line for ln in lines):
        out.append(("  " + t("kernel_ui.line_not_read", where=f"{line[0]}:{line[1]}"), "warn"))
    if s.findings:
        from bob.cis_refs import host_cis
        mine = [h for h in findings if any(getattr(h, "key", "") == k or getattr(h, "key", "").startswith(k + "_")
                                           for k in s.findings)]
        out += [("", "body"), ("  " + t("kernel_ui.head_bob"), "title")]
        if not mine:
            out.append(("  " + t("kernel_ui.no_finding"), "info"))
        for h in mine:
            out.append((f"  [{h.level.value}] {h.message}", "warn"))
            out.append((f"      bob -e {h.key}", "verbatim"))
        for k in s.findings:
            ref, _code = host_cis(k)
            if ref:
                out.append(("  " + t("kernel_ui.cis", finding=k, ref=ref), "info"))
    return out


def sysctl_show(stdscr, curses, t, has_color, s, b=None, found=None, line=None) -> str:
    from bob import sysctl_knowledge as SK
    from bob.tui import fixlog as _fl
    body = sysctl_panel(t, s, b if b is not None else SK.boot(), line, _findings(t) if found is None else found)
    _fl.read_panel(stdscr, curses, t, _title(t, s.name), body, _PANEL_KEYS, has_color, topic="kernel_setting")
    return ""


# --------------------------------------------------------------------------
# The assisted edit of BOB's sysctl file
# --------------------------------------------------------------------------

def form_rows(t, text: str, answers: dict, b) -> "tuple[list, list]":
    from bob import sysctl_knowledge as SK
    from bob import _columns
    from bob._columns import Cell, Row
    rows: list = []
    picks = []
    n = 0
    for group in SK.GROUPS:
        rows.append(("  " + t(f"kernel_ui.group.{group}"), "title"))
        for s in SK.settings():
            if s.group != group:
                continue
            n += 1
            here = [ln for ln in SK.read(text) if ln.name == s.name]
            pending = answers.get(s.key, _UNSET)
            tail = "" if pending is _UNSET else "→ " + (t("kernel_ui.removed") if pending is None else pending)
            rows.append(Row(f"  {n:>2}  {s.name}", (Cell(t("kernel_ui.col_here"), here[-1].value if here else "—"),
                                                    Cell(t("kernel_ui.col_now"), now_text(t, SK.measure(s))),
                                                    Cell(t("kernel_ui.col_boot"), boot_text(t, SK.lines_of(s, b)))),
                            tail))
            picks.append(s)
        rows.append(("", "body"))
    return _columns.laid(rows), picks


def _ask(stdscr, curses, t, has_color, title: str, s, current: str) -> "str | None":
    from bob import manage_logs as ml
    from bob import sysctl_knowledge as SK
    if s.type == "choice":
        from bob.tui import pick
        got = pick.value(stdscr, curses, t, has_color, title, s.name, s.values, [current], topic="pick_value")
        return got[0] if got else None
    typed = ml._context_input(stdscr, t, None, t("kernel_ui.value_prompt", name=s.name), current)
    if typed is None or not typed.strip():
        return None
    why = SK.check_value(s, typed)
    if why:
        raise ValueError(t(f"kernel_ui.bad.{why}", name=s.name, value=typed.strip()))
    return typed.strip()


def generate(text: str, answers: dict) -> str:
    from bob import sysctl_knowledge as SK
    for s in SK.settings():
        if s.key in answers:
            text = SK.generate(s, text, answers[s.key])
    return text


def sysctl_assist(stdscr, curses, t, has_color, f=None, text: "str | None" = None, start=None) -> str:
    """The form of BOB's sysctl file (/etc/sysctl.d/99-hardening.conf). *start*
    (v0.59.0, B-124 lot 4): a setting key to open the cursor on — the pont from
    an audit finding."""
    from bob import sysctl_knowledge as SK
    from bob.tui import _chrome, _help
    from bob.tui import fixlog as _fl
    f = f or bob_file("sysctl")
    if f is None or f.role != "bob" or f.kind != "sysctl":
        return _chrome.info(t("kernel_ui.not_this_file", path=str(f.path) if f is not None else "—"))
    if text is None:
        text = _text_of(f)
    if text is None:
        return _chrome.refused(t("config_ui.cannot_edit", path=str(f.path), state=t("config_files.state." + f.state)))
    b = SK.boot()
    answers: dict = {}
    cursor_i, scroll, status = 0, 0, ""
    if start is not None:
        cursor_i = next((i for i, s in enumerate(form_rows(t, text, answers, b)[1]) if s.key == start), 0)
    later = [p for p in SK.after(str(f.path), b)]
    head = [("  " + t("kernel_ui.form_intro", path=str(f.path)), "info")]
    if later:
        head.append(("  " + t("kernel_ui.read_after", files=", ".join(later)), "warn"))
    head.append(("", "body"))
    while True:
        rows, picks = form_rows(t, text, answers, b)
        h, w = stdscr.getmaxyx()
        from bob.tui.ssh_assist import _laid
        body, selectable = _laid(head + rows, w, lambda x, k: k == "body" and bool(x.strip()))
        selectable = [i for i in selectable if i >= len(_fl._wrap(head, w))]
        body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, _FORM_KEYS, w))
        at = selectable[cursor_i]
        end = selectable[cursor_i + 1] - 1 if cursor_i + 1 < len(selectable) else len(body) - 1
        scroll = 0 if cursor_i == 0 else min(scroll, at)
        scroll = max(scroll, end - body_h + 1)
        title = _title(t, str(f.path), t("kernel_ui.assist_title"))
        _fl._draw(stdscr, curses, t, title, body, _FORM_KEYS, has_color, scroll, at, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _FORM_KEYS)
        if _help.handled(act, stdscr, curses, t, has_color, "kernel_assist_form"):
            continue
        s = picks[cursor_i]
        if act == _keys.BACK:
            if not answers or _chrome.ask_confirm(stdscr, curses, t, t("ssh_assist_ui.drop_ask", count=len(answers))):
                return ""
        elif act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor_i = selectable.index(_fl._move(curses, act, ch, at, selectable, body_h))
        elif act == _keys.SELECT:
            here = [ln for ln in SK.read(text) if ln.name == s.name]
            pending = answers.get(s.key, _UNSET)
            # Without a line here, the cursor starts on the kernel's value now.
            now = SK.measure(s)
            cur = pending if isinstance(pending, str) else here[-1].value if here \
                else now.value if now.state == "value" else ""
            try:
                got = _ask(stdscr, curses, t, has_color, _title(t, str(f.path), s.name), s, cur)
            except ValueError as exc:
                status = _chrome.refused(str(exc))
                continue
            if got is not None:
                answers[s.key] = got
        elif act == _keys.FIELD_REMOVE:
            if any(ln.name == s.name for ln in SK.read(text)) or s.key in answers:
                answers[s.key] = None
            else:
                status = _chrome.info(t("kernel_ui.nothing_to_remove", name=s.name, path=str(f.path)))
        elif act == _keys.KNOWLEDGE:
            status = sysctl_show(stdscr, curses, t, has_color, s, b=b)
        elif act == _keys.FORM_WRITE:
            if not answers:
                status = _chrome.info(t("ssh_assist_ui.nothing_changed"))
                continue
            got = review_and_write(stdscr, curses, t, has_color, f, text, generate(text, answers), answers)
            if got is not None:
                return got


def _held_by_conf(s, now: str) -> bool:
    """The value now is the one /etc/sysctl.conf sets (its note says why)."""
    from bob import sysctl_knowledge as SK
    lines = SK.conf_lines(s)
    return bool(lines) and SK.same(lines[-1].value, now)


def conf_notes(t, answers: dict, b, indent: str = "  ") -> "list[tuple[str, str]]":
    """What /etc/sysctl.conf does to the values asked: sysctl --system reads
    it last, after BOB's file; the boot only through a sysctl.d link."""
    from bob import sysctl_knowledge as SK
    out: "list[tuple[str, str]]" = []
    for key, value in answers.items():
        s = SK.lookup(key)
        lines = SK.conf_lines(s)
        if lines is None:
            return [(indent + t("kernel_ui.conf_unread", path=str(SK.SYSCTL_CONF)), "warn")]
        if not lines or (value is not None and SK.same(lines[-1].value, value)):
            continue
        ln = lines[-1]
        which = "kernel_ui.conf_sets_linked" if b.sysctl_conf_read else "kernel_ui.conf_sets"
        out.append((indent + t(which, where=f"{ln.path}:{ln.number}", name=s.name, value=ln.value), "warn"))
    return out


def review_lines(t, f, old: str, new: str, foot: str) -> "list[tuple[str, str]]":
    from bob.tui.ssh_assist import diff_lines
    body = [("  " + t("ssh_assist_ui.review_head", path=str(f.path)), "title"), ("", "body")]
    body += diff_lines(old, new, str(f.path)) or [("    " + t("ssh_assist_ui.no_change"), "info")]
    body += [("", "body"), ("  " + foot, "info")]
    return body


def review_and_write(stdscr, curses, t, has_color, f, base: str, new: str, answers: "dict | None" = None,
                     topic: str = "kernel_assist_review") -> "str | None":
    """The review; y writes (checked first), then the apply proposed and
    the values measured again. None: back to the form."""
    from bob import sysctl_knowledge as SK
    from bob.tui import _help
    from bob.tui import fixlog as _fl
    from bob.tui.apt_assist import _write
    from bob.tui.bash_assist import _after_write
    from bob.tui.config import propose_reload
    keys = _RESULT_KEYS if new == base else _REVIEW_KEYS
    foot = t("kernel_ui.review_foot." + f.kind)
    notes = conf_notes(t, answers or {}, SK.boot()) if f.kind == "sysctl" else []
    body = _fl._wrap(review_lines(t, f, base, new, foot) + ([("", "body")] + notes if notes else []),
                     stdscr.getmaxyx()[1])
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
            status = propose_reload(stdscr, curses, t, f, status)
            if answers:
                measured_again(stdscr, curses, t, has_color, f, answers)
            return status
        _help.handled(act, stdscr, curses, t, has_color, topic)


def measured_again(stdscr, curses, t, has_color, f, answers: dict) -> None:
    """After the write (and the apply, when confirmed): each setting asked,
    its value now and at boot."""
    from bob import sysctl_knowledge as SK
    from bob.tui import fixlog as _fl
    b = SK.boot()
    body = [("  " + t("kernel_ui.measured_again"), "title"), ("", "body")]
    for key, value in answers.items():
        s = SK.lookup(key)
        now = SK.measure(s)
        lines = SK.lines_of(s, b)
        body.append(("  " + t("kernel_ui.again_row", name=s.name,
                              wanted=t("kernel_ui.removed") if value is None else value,
                              now=now_text(t, now), boot=boot_text(t, lines)), "body"))
        if value is not None and lines and lines[-1].path != str(f.path) and not SK.same(lines[-1].value, value):
            body.append(("      " + t("kernel_ui.won_elsewhere", where=f"{lines[-1].path}:{lines[-1].number}"),
                         "warn"))
        elif value is not None and now.state == "value" and not SK.same(now.value, value) \
                and not _held_by_conf(s, now.value):
            body.append(("      " + t("kernel_ui.not_applied_yet"), "warn"))
    notes = conf_notes(t, answers, b)
    if notes:
        body += [("", "body")] + notes
    _fl._read(stdscr, curses, t, _title(t, str(f.path), t("kernel_ui.result")),
              _fl._wrap(body, stdscr.getmaxyx()[1]), _RESULT_KEYS, has_color, topic="kernel_assist_review")


# --------------------------------------------------------------------------
# The modules
# --------------------------------------------------------------------------

def module_state(t, m: str, st) -> "tuple[str, str]":
    """(the state now, its kind)."""
    if st.builtin is not None and m in st.builtin:
        return t("kernel_ui.module.builtin"), "warn"
    if st.loaded is None:
        return t("kernel_ui.module.unknown"), "info"
    return (t("kernel_ui.module.loaded"), "warn") if m in st.loaded else (t("kernel_ui.module.not_loaded"), "body")


def module_rows(t, st) -> "tuple[list, list]":
    from bob import modprobe_knowledge as MK
    from bob import _columns
    from bob._columns import Cell, Row
    rows: list = []
    kinds: "list[str]" = []
    picks = []
    n = 0
    for group in MK.GROUPS:
        rows.append(("  " + t(f"kernel_ui.module_group.{group}"), "title"))
        for m, g in MK.MODULES:
            if g != group:
                continue
            n += 1
            now, kind = module_state(t, m, st)
            how = MK.kept(m, st)
            lines = MK.lines_of(m, st)
            where = f"← {lines[-1].path}:{lines[-1].number}" if lines else ""
            kinds.append(kind if kind == "warn" else "body")
            rows.append(Row(f"  {n:>2}  {m}", (Cell(t("kernel_ui.col_now"), now),
                                              Cell(t("kernel_ui.col_kept"), t(f"kernel_ui.kept.{how or 'no'}"),
                                                   "good" if how == "install" else None)), where))
            picks.append(m)
        rows.append(("", "body"))
    laid = iter(kinds)
    return [(text, next(laid)) if kind == "body" and text[2:6].strip().isdigit() else (text, kind)
            for text, kind in _columns.laid(rows)], picks


def modules_list(stdscr, curses, t, has_color) -> str:
    """Every module the audit advises keeping from loading: loaded now,
    built in, kept out and by which line; Enter its panel, a keeps it out
    (or lets it load) in BOB's file."""
    from bob import modprobe_knowledge as MK
    from bob.tui import apt_knowledge as AK
    state: dict = {"st": MK.state()}
    title = _title(t, t("kernel_ui.menu.modules"))

    def head():
        st = state["st"]
        out = [("  " + t("kernel_ui.modules_intro"), "info")]
        out += [("  " + t("kernel_ui.unread", path=p, account=_account()), "warn") for p in st.unread]
        if st.loaded is None:
            out.append(("  " + t("kernel_ui.modules_unread"), "warn"))
        return out + [("", "body")]

    def rows_of():
        return module_rows(t, state["st"])

    def on_act(act, m):
        if m is None:
            return "", False
        if act == _keys.SELECT:
            return module_show(stdscr, curses, t, has_color, m, state["st"]), False
        if act == _keys.ASSIST:
            got = module_toggle(stdscr, curses, t, has_color, m, state["st"])
            if got:
                state["st"] = MK.state()
            return got, bool(got)
        return "", False

    def wait(*_a):
        return None
    return AK._list_loop(stdscr, curses, t, has_color, title, head, rows_of, _MODULES_KEYS, on_act,
                         topic="kernel_modules", wait=wait)


def module_panel(t, m: str, st) -> "list[tuple[str, str]]":
    from bob import modprobe_knowledge as MK
    group = dict(MK.MODULES)[m]
    out: "list[tuple[str, str]]" = [(f"  {m} — {t('kernel_ui.module_group.' + group)}", "title"), ("", "body"),
                                    ("  " + t("kernel_ui.head_doc_modules"), "title"),
                                    (f"  {t('kernel_ui.label.what')} {t(f'modules_kb.{m}.what')}", "body"),
                                    (f"  {t('kernel_ui.label.need')} {t(f'modules_kb.{m}.need')}", "body"),
                                    (f"  {t('kernel_ui.label.danger')} {t(f'modules_kb_ui.danger.{group}')}", "warn"),
                                    ("  " + t("kernel_ui.how_kept"), "info"),
                                    ("", "body"), ("  " + t("kernel_ui.head_measured_modules"), "title")]
    now, kind = module_state(t, m, st)
    out.append(("  " + t("kernel_ui.module_now", state=now), kind))
    if st.builtin is not None and m in st.builtin:
        out.append(("      " + t("kernel_ui.builtin_long"), "warn"))
    elif st.loaded is not None and m in st.loaded:
        out.append(("      " + t("kernel_ui.loaded_long", module=m), "warn"))
    lines = MK.lines_of(m, st)
    for ln in lines:
        out.append((f"    {ln.path}:{ln.number}  {ln.directive} {ln.module} {ln.command}".rstrip(), "verbatim"))
    if not lines:
        out.append(("      " + t("kernel_ui.kept_by_none"), "info"))
    how = MK.kept(m, st)
    out.append(("  " + t(f"kernel_ui.kept_long.{how or 'no'}"), "ok" if how == "install" else "info"))
    return out


def module_show(stdscr, curses, t, has_color, m: str, st=None) -> str:
    from bob import modprobe_knowledge as MK
    from bob.tui import fixlog as _fl
    _fl.read_panel(stdscr, curses, t, _title(t, m), module_panel(t, m, st or MK.state()), _PANEL_KEYS, has_color,
                   topic="kernel_module")
    return ""


def module_toggle(stdscr, curses, t, has_color, m: str, st) -> str:
    """BOB's file with *m* kept from loading (both lines), or its lines taken
    out when it holds them: the review, then the write."""
    from bob import modprobe_knowledge as MK
    from bob.tui import _chrome
    f = bob_file("modprobe")
    text = _text_of(f)
    if f is None or text is None:
        return _chrome.refused(t("config_ui.cannot_edit", path=str(f.path) if f else str(MK.BOB_FILE),
                                 state=t("config_files.state." + f.state) if f else "—"))
    mine = [ln for ln in MK.read(text) if ln.module == MK.norm(m)]
    others = [ln for ln in MK.lines_of(m, st) if ln.path != str(f.path)]
    if not mine and others and MK.kept(m, st) == "install":
        return _chrome.info(t("kernel_ui.kept_elsewhere", module=m,
                              where=", ".join(f"{ln.path}:{ln.number}" for ln in others)))
    new = MK.generate(text, m, keep_out=not mine)
    if mine and others:
        new_note = t("kernel_ui.still_elsewhere", where=", ".join(f"{ln.path}:{ln.number}" for ln in others))
    else:
        new_note = ""
    got = review_and_write(stdscr, curses, t, has_color, f, text, new, topic="kernel_assist_review") \
        if not new_note else _review_with_note(stdscr, curses, t, has_color, f, text, new, new_note)
    return got or ""


def _review_with_note(stdscr, curses, t, has_color, f, text, new, note) -> "str | None":
    from bob.tui import _chrome
    from bob.tui import fixlog as _fl
    _fl._draw(stdscr, curses, t, _title(t, str(f.path)), _fl._wrap([("  " + note, "warn")], stdscr.getmaxyx()[1]),
              _chrome.CONFIRM_ACTIONS, has_color, 0, None, "")
    if not _chrome.ask_confirm(stdscr, curses, t, t("kernel_ui.still_elsewhere_ask")):
        return None
    return review_and_write(stdscr, curses, t, has_color, f, text, new, topic="kernel_assist_review")


# --------------------------------------------------------------------------
# i and a in a kernel file's view
# --------------------------------------------------------------------------

def for_line(stdscr, curses, t, has_color, f, text: str) -> str:
    """i in a kernel file's view: a line chosen, then the panel of the
    setting (sysctl) or the module (modprobe) it names."""
    from bob import modprobe_knowledge as MK
    from bob import sysctl_knowledge as SK
    from bob.tui import _chrome, pick
    from bob.tui.config import _title as config_title

    def opened(number: int, text: str) -> str:
        if f.kind == "sysctl":
            ln = next((x for x in SK.read(text, str(f.path)) if x.number == number), None)
            if ln is None:
                return _chrome.refused(t("kernel_ui.line_unknown", number=number))
            s = SK.lookup(ln.name)
            if s is None:
                return _chrome.refused(t("kernel_ui.line_not_in_base", number=number, name=ln.name))
            return sysctl_show(stdscr, curses, t, has_color, s, line=(str(f.path), number))
        ln = next((x for x in MK.read(text, str(f.path)) if x.number == number), None)
        if ln is None or ln.module not in dict(MK.MODULES):
            return _chrome.refused(t("kernel_ui.line_not_in_base", number=number,
                                     name=ln.module if ln else "—"))
        return module_show(stdscr, curses, t, has_color, ln.module)
    from bob.tui.config import line_tones
    return pick.browse(stdscr, curses, t, has_color, config_title(t, t(f"config_files.tool.{f.tool}"), str(f.path)),
                       text, opened, comments="#;", tones=line_tones(t, f))


def assist(stdscr, curses, t, has_color, f, text: str, start=None) -> str:
    """a in a kernel file's view: BOB's sysctl file — its form; BOB's
    modprobe file — the modules' screen; another file is edited with e.
    *start* (v0.59.0, B-124 lot 4): a setting key to open the cursor on — the
    pont from an audit finding; the modules' screen is not keyed by setting."""
    from bob.tui import _chrome
    if f.role == "bob" and f.kind == "sysctl":
        return sysctl_assist(stdscr, curses, t, has_color, f, text, start=start)
    if f.role == "bob" and f.kind == "modprobe":
        return modules_list(stdscr, curses, t, has_color)
    return _chrome.info(t("kernel_ui.not_this_file", path=str(f.path)))
