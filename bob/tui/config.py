"""v0.45.0 (B-048) — ``bob --manage-config``: the configuration files BOB audits.

Asked by the user (23 November 2026), scoped with the user on 29 November 2026:
SSH, ``.bashrc`` (your own, and the system's), the package sources (apt) and
Samba. The landing screen lists the four; a tool's screen its files (those the
service reads, ``Include`` followed); a file's screen its lines, BOB's findings
beside the lines they concern. ``e`` edits through the editor, on a copy, and
nothing is written that the tool refuses (bob/config_files.py); ``c`` the
copies kept — viewed, compared, restored.

Like every module under bob/tui, this one never imports curses at top level.
"""

from __future__ import annotations

from bob.tui import _keys

_HOME_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.pick(4), _keys.COPIES, _keys.ROLLBACK_DELAY, _keys.HELP) \
    + _keys.LANDING_EXIT
_TOOL_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.CONFIG_EDIT, _keys.COPIES, _keys.labelled(_keys.NEW, "file"),
                                 _keys.labelled(_keys.DELETE, "file"),
                                 _keys.HELP) + _keys.NESTED_EXIT
#: ssh and samba: p moves the main file (the audit follows).
_TOOL_PATH_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.CONFIG_EDIT, _keys.COPIES, _keys.PATH,
                                      _keys.labelled(_keys.NEW, "file"), _keys.labelled(_keys.DELETE, "file"), _keys.HELP) + _keys.NESTED_EXIT
_FILE_KEYS = _keys.NAVIGATION + (_keys.CONFIG_EDIT, _keys.COPIES, _keys.HELP) + _keys.NESTED_EXIT
#: v0.48.0 (B-070) — an sshd or ssh file read: i, the panel of a line.
_SSH_FILE_KEYS = _keys.NAVIGATION + (_keys.CONFIG_EDIT, _keys.ASSIST, _keys.COPIES, _keys.KNOWLEDGE, _keys.HELP) \
    + _keys.NESTED_EXIT
_COPIES_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.COMPARE, _keys.RESTORE, _keys.HELP) + _keys.NESTED_EXIT
_READ_KEYS = _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT
_ICON = {"ssh": "🔑", "bashrc": "🐚", "sources": "📦", "samba": "🗂"}
_STATE_KIND = {"readable": "body", "absent": "info", "unreadable": "warn", "not_regular": "warn",
               "not_opened": "info"}


def _title(t, *parts: str) -> str:
    return "  bob --manage-config    " + "  ›  ".join([t("config_ui.title"), *parts])


def _copies_line(t) -> str:
    from bob import config_files as C
    keep = C.load_settings().copies
    return t("config_ui.copies_off") if not keep else t("config_ui.copies_on", count=keep)


def _home_rows(t) -> "list[tuple[str, str]]":
    from bob import config_files as C
    rows = []
    for i, tool in enumerate(C.TOOLS, 1):
        why = C.available(tool)
        found = C.files(tool)
        if why:
            summary, kind = t(f"config_files.unavailable.{why}"), "info"
        else:
            unread = sum(1 for f in found if f.state in ("unreadable", "not_regular"))
            summary = t("config_ui.home_files", count=sum(1 for f in found if f.state == "readable"))
            if unread:
                summary += " — " + t("config_ui.home_unreadable", count=unread)
            kind = "warn" if unread else "body"
        rows.append((f"  {i}  {_ICON[tool]} {t('config_files.tool.' + tool)} — {summary}", kind))
    rows += [("", "body"), ("  " + _copies_line(t), "info"),
             ("  " + t("config_ui.rollback_line", seconds=C.load_settings().rollback), "info")]
    return rows


def _run(stdscr, config, t, status: str = "") -> int:
    """The landing screen, until q."""
    import curses
    from bob import config_files as C
    from bob import manage_logs as ml
    from bob.tui import fixlog as _fl
    try:
        curses.curs_set(0)
    except curses.error:
        pass
    has_color = ml._init_colors_ml()
    cursor = 0
    while True:
        body = _home_rows(t)
        _fl._draw(stdscr, curses, t, _title(t), body, _HOME_KEYS, has_color, 0, cursor, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _HOME_KEYS)
        from bob.tui import _help
        if _help.handled(act, stdscr, curses, t, has_color, "config_home"):
            continue
        if act == _keys.QUIT:
            return 0
        if act == _keys.LANG:
            _keys.toggle_language(config)
        elif act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor = _fl._move(curses, act, ch, cursor, list(range(len(C.TOOLS))), len(C.TOOLS))
        elif act == _keys.SELECT or (act and act.startswith("pick:")):
            cursor = cursor if act == _keys.SELECT else ch - ord("1")
            if C.TOOLS[cursor] == "ssh":
                # v0.47.0 (B-069) — ssh opens a menu: its files, your keys.
                from bob.tui import ssh_keys as _ssh
                status = _ssh.menu(stdscr, curses, t, has_color,
                                   lambda: _tool(stdscr, curses, t, has_color, "ssh"))
            else:
                status = _tool(stdscr, curses, t, has_color, C.TOOLS[cursor])
        elif act == _keys.COPIES:
            status = _copies_setting(stdscr, t)
        elif act == _keys.ROLLBACK_DELAY:
            status = _rollback_setting(stdscr, t)


def run(stdscr, config, t) -> int:
    """The landing screen, until q. v0.46.0 (user, 4 December 2026) — run
    without root, r relaunches the whole menu with it on this wizard
    (bob/tui/switch.py, root_offer); once that menu is left, this one ends
    too."""
    from bob.tui import switch as _switch
    status = ""
    with _switch.root_offer("config") as command:
        while True:
            try:
                return _run(stdscr, config, t, status)
            except _keys.RelaunchAsRoot:
                ended, status = _switch.relaunched(stdscr, command, t)
                if ended:
                    return 0


def _copies_setting(stdscr, t) -> str:
    from bob import config_files as C
    from bob.tui import _chrome
    from bob.tui.cron import _curses_choice_screen
    keep = C.load_settings().copies
    labels = [t("config_ui.copies_choice_off") if n == 0 else t("config_ui.copies_choice", count=n)
              for n in C.COPIES_CHOICES]
    current = C.COPIES_CHOICES.index(keep) if keep in C.COPIES_CHOICES else 0
    choice = _curses_choice_screen(stdscr, t, _title(t, t("config_ui.copies_title")),
                                   t("config_ui.copies_prompt"), labels, current)
    if choice is None or C.COPIES_CHOICES[choice] == keep:
        return ""
    said: "list[str]" = []
    try:
        done = C.set_copies(C.COPIES_CHOICES[choice], t, ask=_asker(stdscr, t), say=said.append)
    except C.ConfigError as exc:
        return _chrome.refused(t(f"config_files.err.{exc.key}", **exc.vars))
    if done:      # v0.47.0 — a journal not written, said after the change
        return _chrome.done(" ".join([done] + [x.strip() for x in said]))
    return _chrome.refused(" ".join(s.strip() for s in said))


#: v0.48.0 (B-071) — the timed rollback's delays offered (30 to 600 s).
ROLLBACK_CHOICES = (30, 60, 120, 180, 300, 600)


def _rollback_setting(stdscr, t) -> str:
    """t on the home: the delay before an sshd file reloaded comes back."""
    from bob import config_files as C
    from bob.tui import _chrome
    from bob.tui.cron import _curses_choice_screen
    now = C.load_settings().rollback
    labels = [t("config_ui.rollback_choice", seconds=n) for n in ROLLBACK_CHOICES]
    current = ROLLBACK_CHOICES.index(now) if now in ROLLBACK_CHOICES else 2
    choice = _curses_choice_screen(stdscr, t, _title(t, t("config_ui.rollback_title")),
                                   t("config_ui.rollback_prompt"), labels, current)
    if choice is None or ROLLBACK_CHOICES[choice] == now:
        return ""
    said: "list[str]" = []
    try:
        done = C.set_rollback(ROLLBACK_CHOICES[choice], t, ask=_asker(stdscr, t), say=said.append)
    except C.ConfigError as exc:
        return _chrome.refused(t(f"config_files.err.{exc.key}", **exc.vars))
    if done:
        return _chrome.done(" ".join([done] + [x.strip() for x in said]))
    return _chrome.refused(" ".join(s.strip() for s in said))


def _asker(stdscr, t):
    from bob import manage_logs as ml
    return lambda q: ml._context_confirm(stdscr, t, None, q)


def _file_row(t, f, width: int) -> str:
    from bob import _names
    role = t("config_files.role." + f.role)
    state = t("config_files.state." + f.state)
    rights = f"  {f.owner} {f.mode:o}" if f.owner else ""
    via = "  " + t("config_ui.via", path=f.via) if f.via else ""
    return f"  {_names.cell(str(f.path), width)}  {role} · {state}{rights}{via}"


def _tool(stdscr, curses, t, has_color, tool: str) -> str:
    """A tool's files; Enter shows one, e edits it, c its copies."""
    from bob import config_files as C
    from bob.tui import _chrome
    from bob.tui import fixlog as _fl
    keys = _TOOL_PATH_KEYS if tool in C.AUDITED else _TOOL_KEYS
    cursor, status = 0, ""
    while True:
        why = C.available(tool)
        groups = C.grouped(C.files(tool))
        found = [f for _g, fs in groups for f in fs]
        width = max([len(str(f.path)) for f in found] + [20])
        # Under their groups, the keys apart from the configuration files (the
        # user, 29 November 2026); a group's title is not a row to select.
        body, rows = [], []
        for n, (group, fs) in enumerate(groups):
            if n:
                body.append(("", "body"))
            body.append(("  " + t(f"config_ui.group.{group}"), "title"))
            for f in fs:
                rows.append(len(body))
                body.append((_file_row(t, f, width), _STATE_KIND.get(f.state, "body")))
        h, w = stdscr.getmaxyx()
        tail = [("", "body")]
        if why:
            tail.append(("  " + t(f"config_files.unavailable.{why}"), "warn"))
        tail.append(("  " + t(f"config_ui.tool_note.{tool}"), "info"))
        if tool in C.AUDITED and tool in C.load_settings().paths:
            tail.append(("  " + t("config_ui.path_set", path=C.load_settings().paths[tool]), "info"))
        if tool in C.AUDITED:
            used = C.service_reads(tool)
            if used is not None and used != C.main_path(tool):
                # The screen and the audit read one file, the service another.
                tail.append(("  " + t("config_ui.service_reads_other", path=str(C.main_path(tool)),
                                      used=str(used)), "warn"))
        cursor = min(cursor, max(0, len(found) - 1))
        body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, keys, w))
        at = rows[cursor] if rows else None
        # The list scrolls with the cursor: apt's files alone fill a screen.
        scroll = 0 if at is None else max(0, at - body_h + 1)
        if at is not None and cursor == 0:
            scroll = 0
        _fl._draw(stdscr, curses, t, _title(t, t("config_files.tool." + tool)), body + _fl._wrap(tail, w),
                  keys, has_color, scroll, at, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, keys)
        from bob.tui import _help
        if _help.handled(act, stdscr, curses, t, has_color, "config_tool"):
            continue
        if act == _keys.BACK:
            return ""
        if act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            if rows:
                cursor = rows.index(_fl._move(curses, act, ch, rows[cursor], rows, body_h))
            continue
        f = found[cursor] if found else None
        if act == _keys.SELECT and f:
            status = _file(stdscr, curses, t, has_color, f)
        elif act == _keys.CONFIG_EDIT and f:
            status = _edit(stdscr, curses, t, f)
        elif act == _keys.COPIES and f:
            status = _copies(stdscr, curses, t, has_color, f)
        elif act == _keys.PATH and tool in C.AUDITED:
            status = _path(stdscr, t, tool)
        elif act == _keys.NEW:
            status = _add(stdscr, t, tool)
        elif act == _keys.DELETE and f:
            if f.role != "added":
                status = _chrome.info(t("config_ui.not_added", path=str(f.path)))
            elif _chrome.ask_confirm(stdscr, curses, t, t("config_ui.confirm_remove", path=str(f.path))):
                status = _do(lambda say, f=f: C.add_file(tool, str(f.path), t, remove=True, ask=_asker(stdscr, t),
                                                         say=say), t)


def _do(call, t) -> str:
    """*call* given a ``say`` that collects what it says. v0.47.0 — without
    one, a journal not written was printed on the terminal under the screen
    (scrolling it) and never read; it now ends the status."""
    from bob import config_files as C
    from bob.tui import _chrome
    said: "list[str]" = []
    try:
        done = call(said.append)
    except C.ConfigError as exc:
        return _chrome.refused(" ".join([t(f"config_files.err.{exc.key}", **exc.vars)
                                         + (_keys.root_hint(t) if exc.key == "needs_root" else "")]
                                        + [x.strip() for x in said]))
    if not done:
        return _chrome.refused(" ".join(x.strip() for x in said)) if said else ""
    return _chrome.done(" ".join([done] + [x.strip() for x in said]))


def _path(stdscr, t, tool: str) -> str:
    from bob import config_files as C
    from bob import manage_logs as ml
    current = C.load_settings().paths.get(tool, "")
    typed = ml._context_input(stdscr, t, None, t("config_ui.path_prompt", default=str(C.main_path(tool))),
                              default=current)
    if typed is None or typed.strip() == current:
        return ""
    return _do(lambda say: C.set_path(tool, typed.strip(), t, ask=_asker(stdscr, t), say=say), t)


def _add(stdscr, t, tool: str) -> str:
    from bob import config_files as C
    from bob import manage_logs as ml
    typed = ml._context_input(stdscr, t, None, t("config_ui.add_prompt"))
    if not typed or not typed.strip():
        return ""
    return _do(lambda say: C.add_file(tool, typed.strip(), t, ask=_asker(stdscr, t), say=say), t)


def file_lines(t, f, text: str, found: list) -> "list[tuple[str, str]]":
    """The file's lines, numbered, each marked when a finding of BOB concerns
    the directive it sets; then those findings, with their explanation."""
    from bob import config_files as C
    from bob.scoring import FindingLevel
    marks = C.marks(f.tool, text, found)
    lines = text.splitlines()
    pad = len(str(len(lines)))
    body = []
    for n, line in enumerate(lines, 1):
        hits = marks.get(n, [])
        if hits:
            worst = "alert" if any(h.level == FindingLevel.ALERT for h in hits) else "warn"
            body.append((f"  {n:>{pad}} {'✖' if worst == 'alert' else '⚠'} {line}", worst))
        else:
            body.append((f"  {n:>{pad}}   {line}", "body"))
    shown = []
    for n in sorted(marks):
        for h in marks[n]:
            if h not in shown:
                shown.append(h)
    body.append(("", "body"))
    if shown:
        body.append(("  " + t("config_ui.findings_head", count=len(shown)), "info"))
        for h in shown:
            kind = "alert" if h.level == FindingLevel.ALERT else "warn" if h.level == FindingLevel.WARN else "info"
            body.append((f"  [{h.level.value}] {h.message}", kind))
            if h.key:
                body.append((f"      bob -e {h.key}", "verbatim"))
    elif f.tool in ("ssh", "samba"):
        body.append(("  " + t("config_ui.no_findings"), "info"))
    return body


def _file(stdscr, curses, t, has_color, f) -> str:
    """One file: its lines, BOB's findings beside them; e edits, c copies;
    i (an sshd or ssh file read) the knowledge base's panel of a line."""
    from bob import config_files as C
    from bob.tui import fixlog as _fl
    found = C.findings(f.tool, t)
    status = ""
    while True:
        head = [("  " + _file_row(t, f, len(str(f.path))).strip(), "info"), ("", "body")]
        text = None
        if f.state != "readable":
            body = head + [("  " + t("config_files.state." + f.state), "warn")]
        else:
            try:
                text = C.read_text(f)
                body = head + file_lines(t, f, text, found)
            except C.ConfigError as exc:
                body = head + [("  " + t(f"config_files.err.{exc.key}", **exc.vars), "warn")]
        keys = _SSH_FILE_KEYS if text is not None and f.kind in ("sshd", "ssh") else _FILE_KEYS
        act = _fl._read(stdscr, curses, t, _title(t, str(f.path)), body, keys, has_color,
                        status, topic="config_file")
        status = ""
        if act == _keys.BACK:
            return ""
        if act == _keys.CONFIG_EDIT:
            status = _edit(stdscr, curses, t, f)
            f = next((g for g in C.files(f.tool) if g.path == f.path), f)
        elif act == _keys.COPIES:
            status = _copies(stdscr, curses, t, has_color, f)
        elif act == _keys.KNOWLEDGE and text is not None:
            status = _knowledge(stdscr, curses, t, has_color, f, text)
        elif act == _keys.ASSIST and text is not None:
            # v0.48.0 (B-071) — the assisted edit (bob/tui/ssh_assist.py).
            from bob.tui import ssh_assist as SA
            status = SA.assist(stdscr, curses, t, has_color, f, text)
            f = next((g for g in C.files(f.tool) if g.path == f.path), f)
        if act in (_keys.CONFIG_EDIT, _keys.COPIES, _keys.ASSIST):
            # v0.48.0 — the findings measured again after a write (e, a copy
            # restored, the form): measured on Ubuntu 26.04 (5 December 2026),
            # "MaxAuthTries = 6" stayed beside the line just set to 5.
            found = C.findings(f.tool, t)


def _knowledge(stdscr, curses, t, has_color, f, text: str) -> str:
    """v0.48.0 (B-070) — the number of a line, then the panel of the
    directive it sets (bob/tui/ssh_knowledge.py)."""
    from bob import manage_logs as ml
    from bob import ssh_knowledge as K
    from bob.tui import _chrome
    from bob.tui import ssh_knowledge as SK
    lines = text.splitlines()
    typed = ml._context_input(stdscr, t, None, t("ssh_kb_ui.line_prompt", last=len(lines)))
    if not typed or not typed.strip():
        return ""
    if not typed.strip().isdigit() or not 1 <= int(typed) <= len(lines):
        return _chrome.refused(t("ssh_kb_ui.line_bad", typed=typed.strip(), last=len(lines)))
    number = int(typed)
    parsed = K.parse_line(lines[number - 1])
    if parsed is None:
        return _chrome.refused(t("ssh_kb_ui.line_empty", number=number))
    side = "sshd" if f.kind == "sshd" else "ssh"
    line = K.Line(str(f.path), number, lines[number - 1], parsed[0], parsed[1])
    return SK.show(stdscr, curses, t, has_color, side, parsed[0], line)


def _suspended(stdscr, curses, call):
    """*call* with the terminal given back (the editor's), then BOB's screen."""
    curses.def_prog_mode()
    curses.endwin()
    try:
        return call()
    finally:
        curses.reset_prog_mode()
        stdscr.clear()
        stdscr.refresh()


def _edit(stdscr, curses, t, f, start: "bytes | None" = None) -> str:
    """Edit *f*; a text the tool refuses is said, and may be edited again —
    never written."""
    from bob import config_files as C
    from bob.tui import _chrome
    if f.state in ("unreadable", "not_regular") or (f.state == "absent" and not f.own):
        return _chrome.refused(t("config_ui.cannot_edit", path=str(f.path), state=t("config_files.state." + f.state)))
    while True:
        said: "list[str]" = []
        try:
            out = _suspended(stdscr, curses, lambda start=start, said=said: C.edit(
                f, t, start=start, ask=_asker(stdscr, t), say=said.append))
        except C.ConfigError as exc:
            return _chrome.refused(t(f"config_files.err.{exc.key}", **exc.vars))
        if out.kind == "refused" or out.kind == "changed":
            lines = out.lines if out.kind == "refused" else [t("config_ui.changed_meanwhile", path=str(f.path))]
            if _refused(stdscr, curses, t, f, lines):
                start = out.text
                continue
            return _chrome.refused(t("config_ui.not_written", path=str(f.path)))
        return _after(stdscr, curses, t, f, out, said)


def _refusal_body(t, f, lines: "list[str]") -> "list[tuple[str, str]]":
    """What the tool said of a text it refused; then, when its words leave the
    cause obscure, what it means (``config_files.refusal_hint``)."""
    from bob import config_files as C
    body = [("  " + t("config_ui.refused_head", path=str(f.path)), "alert"), ("", "body")]
    body += [("  " + ln, "verbatim") for ln in lines] or [("  " + t("config_ui.refused_silent"), "body")]
    hint = C.refusal_hint(f.tool, lines, t)
    if hint:
        body += [("", "body"), ("  " + hint, "warn")]
    body += [("", "body"), ("  " + t("config_ui.refused_nothing_written"), "info")]
    return body


def _refused(stdscr, curses, t, f, lines: "list[str]") -> bool:
    """What the tool said; True to edit the refused text again."""
    from bob.tui import _chrome
    from bob.tui import fixlog as _fl
    body = _refusal_body(t, f, lines)
    import curses as _c
    has_color = _c.has_colors()
    _fl._draw(stdscr, curses, t, _title(t, str(f.path)), _fl._wrap(body, stdscr.getmaxyx()[1]),
              _chrome.CONFIRM_ACTIONS, has_color, 0, None, "")
    return _chrome.ask_confirm(stdscr, curses, t, t("config_ui.edit_again"))


def _after(stdscr, curses, t, f, out, said: "list[str]") -> str:
    """The outcome of a write; the reload proposed, run only when confirmed."""
    from bob import config_files as C
    from bob.tui import _chrome
    if out.kind == "unchanged":
        return _chrome.info(t("config_ui.unchanged", path=str(f.path)))
    if out.kind == "refused_team":
        return _chrome.refused(" ".join(s.strip() for s in said) or t("config_ui.not_written", path=str(f.path)))
    if out.kind != "written":
        return _chrome.refused(t("config_ui.failed", path=str(f.path), reason="; ".join(out.lines)))
    done = t("config_ui.written", path=str(f.path)) + (
        " " + t("config_ui.copy_kept") if out.copy else "")
    # v0.47.0 — what the write said (a journal not written) was dropped once
    # the file was written: it ends the status now.
    done = " ".join([done] + [x.strip() for x in said])
    if f.kind == "sshd":
        # v0.48.0 (B-071, the user, 5 December 2026) — every sshd file
        # written here reloads with the timed rollback armed first.
        import curses as _c
        from bob.tui import ssh_assist as SA
        return SA.guarded_reload(stdscr, curses, t, _c.has_colors(), f, done)
    command, note = C.reload_command(f.tool)
    if command and _chrome.ask_confirm(stdscr, curses, t, t("config_ui.reload_ask", command=" ".join(command))):
        reload_said: "list[str]" = []
        code, last = C.run_reload(f.tool, command, say=reload_said.append)
        done = " ".join([done] + [x.strip() for x in reload_said])
        if code != 0:
            return _chrome.refused(done + " " + t("config_ui.reload_failed", code=code, last=last))
        return _chrome.done(done + " " + t("config_ui.reloaded"))
    return _chrome.done(done + (" " + t(f"config_files.{note}") if note else ""))


def _copies(stdscr, curses, t, has_color, f) -> str:
    """The copies kept of *f*: Enter shows one, c compares it with the file,
    r restores it (validated and written as an edit is)."""
    from bob import config_files as C
    from bob.tui import _chrome
    from bob.tui import fixlog as _fl
    cursor, status = 0, ""
    while True:
        kept = C.copies(f)
        h, w = stdscr.getmaxyx()
        if kept:
            body = [(f"  {c.at[:16].replace('T', ' ')}  {c.by:<12} {t('config_files.copy_op.' + c.op)}  "
                     f"{t('config_ui.bytes', count=c.size)}", "body") for c in kept]
        else:
            body = [("  " + t("config_ui.no_copies"), "info")]
        tail = [("", "body"), ("  " + _copies_line(t), "info")]
        cursor = min(cursor, max(0, len(kept) - 1))
        body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, _COPIES_KEYS, w))
        _fl._draw(stdscr, curses, t, _title(t, str(f.path), t("config_ui.copies_title")),
                  body + _fl._wrap(tail, w), _COPIES_KEYS, has_color, 0, cursor if kept else None, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _COPIES_KEYS)
        from bob.tui import _help
        if _help.handled(act, stdscr, curses, t, has_color, "config_copies"):
            continue
        if act == _keys.BACK:
            return status
        if act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor = _fl._move(curses, act, ch, cursor, list(range(len(kept))), body_h)
            continue
        if not kept:
            continue
        c = kept[cursor]
        if act == _keys.SELECT:
            try:
                text = C.copy_text(f, c)
            except C.ConfigError as exc:
                status = _chrome.refused(t(f"config_files.err.{exc.key}", **exc.vars))
                continue
            lines = [("  " + ln, "body") for ln in text.splitlines()]
            _fl._read(stdscr, curses, t, _title(t, c.name), lines, _READ_KEYS, has_color, topic="config_copy")
        elif act == _keys.COMPARE:
            try:
                diff = C.compare(f, c)
            except C.ConfigError as exc:
                status = _chrome.refused(t(f"config_files.err.{exc.key}", **exc.vars))
                continue
            kinds = {"+": "ok", "-": "alert", "@": "info"}
            lines = [("  " + ln, kinds.get(ln[:1], "body")) for ln in diff] or [
                ("  " + t("config_ui.same_as_file"), "info")]
            _fl._read(stdscr, curses, t, _title(t, c.name, t("config_ui.compare_title")), lines, _READ_KEYS,
                      has_color, topic="config_copy")
        elif act == _keys.RESTORE:
            if not _chrome.ask_confirm(stdscr, curses, t, t("config_ui.confirm_restore", at=c.at[:16].replace("T", " "),
                                                             path=str(f.path))):
                status = _chrome.info(t("tui.cancelled"))
                continue
            said: "list[str]" = []
            try:
                out = C.restore(f, c, t, ask=_asker(stdscr, t), say=said.append)
            except C.ConfigError as exc:
                status = _chrome.refused(t(f"config_files.err.{exc.key}", **exc.vars))
                continue
            if out.kind == "refused":
                _refused_read(stdscr, curses, t, has_color, f, out.lines)
                status = _chrome.refused(t("config_ui.not_written", path=str(f.path)))
            else:
                status = _after(stdscr, curses, t, f, out, said)


def _refused_read(stdscr, curses, t, has_color, f, lines):
    from bob.tui import fixlog as _fl
    body = _refusal_body(t, f, lines)
    _fl._read(stdscr, curses, t, _title(t, str(f.path)), body, _READ_KEYS, has_color, topic="config_copy")


def text_report(t) -> "list[str]":
    """``bob --manage-config`` without a terminal: what the screen would list;
    editing needs one."""
    from bob import config_files as C
    out = [t("config_ui.title"), ""]
    for tool in C.TOOLS:
        out.append(f"{t('config_files.tool.' + tool)}")
        why = C.available(tool)
        if why:
            out.append("  " + t(f"config_files.unavailable.{why}"))
        for group, fs in C.grouped(C.files(tool)):
            out.append("  " + t(f"config_ui.group.{group}"))
            out += ["  " + _file_row(t, f, max(20, len(str(f.path)))) for f in fs]
        out.append("")
    out += [_copies_line(t), "", t("config_ui.needs_terminal")]
    return out
