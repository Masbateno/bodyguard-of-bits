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

from bob import _names
from bob.tui import _keys
from bob.config_files import TOOLS as _TOOLS

#: v0.51.0 — one digit per tool (CUPS, the fifth, was announced "1-4" and
#: unreachable by its digit).
_HOME_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.pick(len(_TOOLS)), _keys.COPIES, _keys.ROLLBACK_DELAY, _keys.HELP) \
    + _keys.LANDING_EXIT
_TOOL_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.CONFIG_EDIT, _keys.COPIES, _keys.labelled(_keys.NEW, "file"),
                                 _keys.labelled(_keys.DELETE, "file"),
                                 _keys.HELP) + _keys.NESTED_EXIT
#: ssh and samba: p moves the main file (the audit follows).
_TOOL_PATH_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.CONFIG_EDIT, _keys.COPIES, _keys.PATH,
                                      _keys.labelled(_keys.NEW, "file"), _keys.labelled(_keys.DELETE, "file"), _keys.HELP) + _keys.NESTED_EXIT
#: v0.59.0 (B-126 lot 1) — nftables: one script the service loads, no drop-in
#: directory, so no add/remove-a-file (n/d); the rules are edited inside it (a).
_TOOL_NODROPIN_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.CONFIG_EDIT, _keys.COPIES, _keys.HELP) + _keys.NESTED_EXIT
#: Tools with a single script and no drop-in directory: n/d make no sense.
_NO_DROPIN = frozenset({"nftables"})
_FILE_KEYS = _keys.NAVIGATION + (_keys.CONFIG_EDIT, _keys.COPIES, _keys.HELP) + _keys.NESTED_EXIT
#: v0.48.0 (B-070) — an sshd or ssh file read: i, the panel of a line.
_SSH_FILE_KEYS = _keys.NAVIGATION + (_keys.CONFIG_EDIT, _keys.ASSIST, _keys.COPIES, _keys.ORIGIN, _keys.KNOWLEDGE,
                                     _keys.HELP) + _keys.NESTED_EXIT
#: v0.50.0 (B-077) — a bash file read: i the panel of a line's setting, a
#: the assisted edit (~/.bashrc and BOB's file).
_BASH_FILE_KEYS = _keys.NAVIGATION + (_keys.CONFIG_EDIT, _keys.ASSIST, _keys.COPIES,
                                      _keys.labelled(_keys.KNOWLEDGE, "setting"), _keys.HELP) + _keys.NESTED_EXIT
#: v0.50.0 (B-078) — an apt file read: i the panel of a line (a setting, an
#: entry, a pin), a its assisted edit.
_APT_FILE_KEYS = _keys.NAVIGATION + (_keys.CONFIG_EDIT, _keys.ASSIST, _keys.COPIES, _keys.ORIGIN,
                                     _keys.labelled(_keys.KNOWLEDGE, "line"), _keys.HELP) + _keys.NESTED_EXIT
#: v0.50.0 (B-079) — a Samba file read: i the panel of a line's parameter, a
#: the assisted edit of a line's section.
_SAMBA_FILE_KEYS = _keys.NAVIGATION + (_keys.CONFIG_EDIT, _keys.labelled(_keys.ASSIST, "section"), _keys.COPIES,
                                       _keys.ORIGIN, _keys.labelled(_keys.KNOWLEDGE, "line"), _keys.HELP) \
    + _keys.NESTED_EXIT
#: v0.51.0 — a CUPS file read: i the panel of a line's directive, a the
#: assisted edit of the file's directives.
_CUPS_FILE_KEYS = _keys.NAVIGATION + (_keys.CONFIG_EDIT, _keys.ASSIST, _keys.COPIES, _keys.ORIGIN,
                                      _keys.labelled(_keys.KNOWLEDGE, "line"), _keys.HELP) + _keys.NESTED_EXIT
#: v0.51.0 — a kernel file read: i the panel of a line's setting or module, a
#: the assisted edit (BOB's files).
_KERNEL_FILE_KEYS = _keys.NAVIGATION + (_keys.CONFIG_EDIT, _keys.ASSIST, _keys.COPIES, _keys.ORIGIN,
                                        _keys.labelled(_keys.KNOWLEDGE, "line"), _keys.HELP) + _keys.NESTED_EXIT
#: v0.51.0 — a GRUB file read: i the panel of a line's setting, a the
#: assisted edit (a settings file's form; BOB's script: the password).
_GRUB_FILE_KEYS = _keys.NAVIGATION + (_keys.CONFIG_EDIT, _keys.ASSIST, _keys.COPIES, _keys.ORIGIN,
                                      _keys.labelled(_keys.KNOWLEDGE, "line"), _keys.HELP) + _keys.NESTED_EXIT
#: v0.59.0 (B-126 lot 1) — an nftables script read: a the rule screen (the
#: closed catalogue, each rule added to or reverted from the file).
_NFTABLES_FILE_KEYS = _keys.NAVIGATION + (_keys.CONFIG_EDIT, _keys.labelled(_keys.ASSIST, "rule"), _keys.COPIES,
                                          _keys.HELP) + _keys.NESTED_EXIT
_COPIES_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.COMPARE, _keys.RESTORE, _keys.HELP) + _keys.NESTED_EXIT
#: v0.59.0 (B-125) — the origin panel: r restores the package original (only
#: offered when the file drifted and the original was found offline).
_ORIGIN_KEYS = _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT
_ORIGIN_RESTORE_KEYS = _keys.NAVIGATION + (_keys.RESTORE, _keys.HELP) + _keys.NESTED_EXIT
_READ_KEYS = _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT
_ICON = {"ssh": "🔑", "bashrc": "🐚", "sources": "📦", "samba": "🗂", "cups": "🖨", "kernel": "🐧",
         "grub": "🥾", "nftables": "🧱", "ufw": "🛡"}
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
        elif tool == "ufw":
            # v0.59.0 (B-126 lot 2) — ufw is a command tool, no files: its
            # summary is the count of hardening actions, not of files.
            from bob import ufw_knowledge as _uk
            summary, kind = t("ufw_ui.home_actions", count=len(_uk.actions())), "body"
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
            elif C.TOOLS[cursor] == "bashrc":
                # v0.50.0 (B-077) — bash opens a menu: its files, its settings.
                from bob.tui import bash_knowledge as _bk
                status = _bk.menu(stdscr, curses, t, has_color,
                                  lambda: _tool(stdscr, curses, t, has_color, "bashrc"))
            elif C.TOOLS[cursor] == "sources":
                # v0.50.0 (B-078) — apt opens a menu: its files, its settings,
                # its sources, its pins.
                from bob.tui import apt_knowledge as _ak
                status = _ak.menu(stdscr, curses, t, has_color,
                                  lambda: _tool(stdscr, curses, t, has_color, "sources"))
            elif C.TOOLS[cursor] == "samba":
                # v0.50.0 (B-079) — Samba opens a menu: its files, [global],
                # its shares.
                from bob.tui import samba_knowledge as _sk
                status = _sk.menu(stdscr, curses, t, has_color,
                                  lambda: _tool(stdscr, curses, t, has_color, "samba"))
            elif C.TOOLS[cursor] == "cups":
                # v0.51.0 — CUPS opens a menu: its files, its directives.
                from bob.tui import cups_knowledge as _ck
                status = _ck.menu(stdscr, curses, t, has_color,
                                  lambda: _tool(stdscr, curses, t, has_color, "cups"))
            elif C.TOOLS[cursor] == "kernel":
                # v0.51.0 — the kernel opens a menu: its files, its settings,
                # its modules, the kernels installed.
                from bob.tui import kernel_config as _kc
                status = _kc.menu(stdscr, curses, t, has_color,
                                  lambda: _tool(stdscr, curses, t, has_color, "kernel"))
            elif C.TOOLS[cursor] == "grub":
                # v0.51.0 — GRUB opens a menu: its files, its settings, the
                # kernel's command line, the superuser password.
                from bob.tui import grub_config as _gc
                status = _gc.menu(stdscr, curses, t, has_color,
                                  lambda: _tool(stdscr, curses, t, has_color, "grub"))
            elif C.TOOLS[cursor] == "ufw":
                # v0.59.0 (B-126 lot 2) — ufw opens its own command screen (no
                # files): the hardening actions, their state, the command each
                # applies — shown, never run here (the live apply is lot 3).
                from bob.tui import ufw_config as _uc
                status = _uc.screen(stdscr, curses, t, has_color)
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


def _file_fields(t, f) -> "list[str]":
    from bob import _names
    role = t("config_files.role." + ("bob_" + f.kind if f.role == "bob" and f.tool in ("sources", "kernel", "grub")
                                     else f.role))
    return [_names.mark(str(f.path)), role, t("config_files.state." + f.state),
            f"{f.owner} {f.mode:o}" if f.owner else "", t("config_ui.via", path=f.via) if f.via else ""]


def _file_rows(t, fs) -> "list[str]":
    """One row per file, its role, state, owner and rights each in a column
    of its own (v0.50.0, CONVENTIONS.md "Columns line up": the state
    followed the role's length)."""
    from bob import _columns
    return ["  " + line for line in _columns.table([_file_fields(t, f) for f in fs])]


def _tool(stdscr, curses, t, has_color, tool: str) -> str:
    """A tool's files; Enter shows one, e edits it, c its copies."""
    from bob import config_files as C
    from bob.tui import _chrome
    from bob.tui import fixlog as _fl
    keys = _TOOL_PATH_KEYS if tool in C.AUDITED else _TOOL_NODROPIN_KEYS if tool in _NO_DROPIN else _TOOL_KEYS
    cursor, status = 0, ""
    while True:
        why = C.available(tool)
        groups = C.grouped(C.files(tool))
        found = [f for _g, fs in groups for f in fs]
        laid = iter(_file_rows(t, found))
        # Under their groups, the keys apart from the configuration files (the
        # user, 29 November 2026); a group's title is not a row to select.
        body, rows = [], []
        for n, (group, fs) in enumerate(groups):
            if n:
                body.append(("", "body"))
            body.append(("  " + t(f"config_ui.group.{group}"), "title"))
            for f in fs:
                rows.append(len(body))
                body.append((next(laid), _STATE_KIND.get(f.state, "body")))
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
        elif act == _keys.DELETE and tool in ("sources", "ssh") and not (f and f.role == "added"):
            # v0.58.0 (user, 21 December 2026) — delete configuration drop-ins
            # from disk, chosen in the list; the "added" registry delete stays.
            status = _delete_files(stdscr, curses, t, has_color, tool, found)
        elif act == _keys.DELETE and f:
            if f.role != "added":
                status = _chrome.info(t("config_ui.not_added", path=str(f.path)))
            elif _chrome.ask_confirm(stdscr, curses, t, t("config_ui.confirm_remove", path=str(f.path))):
                status = _do(lambda say, f=f: C.add_file(tool, str(f.path), t, remove=True, ask=_asker(stdscr, t),
                                                         say=say), t)


def _delete_files(stdscr, curses, t, has_color, tool, found) -> str:
    """v0.58.0 (user, 21 December 2026) — delete configuration drop-ins of
    *tool* from disk, chosen in the list (pick, many); a restorable copy of
    each kept first. Only the drop-ins
    :func:`config_files.is_deletable_file` accepts are offered — never a main
    file (``/etc/apt/sources.list``, ``sshd_config``, ``ssh_config``)."""
    from bob import config_files as C
    from bob import _names
    from bob.tui import _chrome, pick
    targets = [g for g in found if C.is_deletable_file(g)]
    if not targets:
        return _chrome.info(t("config_ui.no_file_to_delete"))
    items = [_names.mark(str(g.path)) for g in targets]
    chosen = pick.choose(stdscr, curses, t, has_color, _title(t, t(f"config_files.tool.{tool}")),
                         t("config_ui.delete_files_head"), items, many=True, topic="delete_files")
    if not chosen:
        return ""
    picked = [targets[i] for i in chosen]
    if not _chrome.ask_confirm(stdscr, curses, t, t("config_ui.confirm_delete_files", count=len(picked))):
        return ""
    said: "list[str]" = []
    done: "list[str]" = []
    failed: "list[str]" = []
    for g in picked:
        try:
            out = C.remove_config_file(tool, str(g.path), t, ask=_asker(stdscr, t), say=said.append)
        except C.ConfigError as exc:
            failed.append(t(f"config_files.err.{exc.key}", **exc.vars)
                          + (_keys.root_hint(t) if exc.key == "needs_root" else ""))
            continue
        if out.kind == "deleted":
            done.append(str(g.path))
        elif out.kind == "refused_team":
            pass  # its reason is in `said`, written to the team journal
        else:
            failed.append(t("config_ui.failed", path=str(g.path), reason="; ".join(out.lines)))
    parts: "list[str]" = []
    if done:
        parts.append(t("config_ui.deleted", count=len(done))
                     + (" " + t("config_ui.copy_kept") if C.load_settings().copies else ""))
    parts += [x.strip() for x in said]
    parts += failed
    text = " ".join(p for p in parts if p)
    if done:
        return _chrome.done(text)
    return _chrome.refused(text) if text else ""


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


def compare_lines(t, diff: "list[str]") -> "list[tuple[str, str]]":
    """A copy compared with the file: each line of the diff in the colour of
    what it does, the file's text shown as it is (v0.50.0: never a colour
    inside it)."""
    kinds = {"+": "ok", "-": "alert", "@": "info"}
    return [("  " + _names.as_is(ln), kinds.get(ln[:1], "body")) for ln in diff] or [
        ("  " + t("config_ui.same_as_file"), "info")]


def tone_of(hits: list) -> str:
    """A marked line's colour: alert when one of its findings is an ALERT."""
    from bob.scoring import FindingLevel
    return "alert" if any(h.level == FindingLevel.ALERT for h in hits) else "warn"


#: v0.51.0 — the findings of the file view last drawn, by tool: i's list of
#: lines marks the lines that view marks (asked by the user, 12 December
#: 2026: "il serait bien de signaler les lignes qui comportent un warning").
_FOUND: "dict[str, list]" = {}


def line_tones(t, f):
    """For pick.browse: a text of *f* → {line number: "warn" | "alert"}, from
    the findings the file's view showed — none outside that view (the audit
    is never run again for a list of lines)."""
    from bob import config_files as C

    def tones(text: str) -> "dict[int, str]":
        found = _FOUND.get(f.tool) or []
        return {n: tone_of(hits) for n, hits in C.marks(f.tool, text, found).items()}
    return tones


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
            worst = tone_of(hits)
            body.append((f"  {n:>{pad}} {'✖' if worst == 'alert' else '⚠'} {_names.as_is(line)}", worst))
        else:
            # v0.50.0 — the file's own text: never a colour inside it.
            body.append((f"  {n:>{pad}}   {_names.as_is(line)}", "body"))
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
    elif f.tool in ("ssh", "samba", "cups", "kernel", "grub"):
        body.append(("  " + t("config_ui.no_findings"), "info"))
    return body


def _file(stdscr, curses, t, has_color, f, start=None) -> str:
    """One file: its lines, BOB's findings beside them; e edits, c copies;
    i (an sshd or ssh file read) the knowledge base's panel of a line. *start*
    (v0.59.0, B-124 lot 4): a directive key the assisted edit opens on — the
    pont from an audit finding."""
    from bob import config_files as C
    found = C.findings(f.tool, t)
    # v0.51.0 — i's list of lines marks the lines this view marks, while
    # this view is open (line_tones).
    _FOUND[f.tool] = list(found)
    try:
        return _file_view(stdscr, curses, t, has_color, f, found, start=start)
    finally:
        _FOUND.pop(f.tool, None)


def _file_view(stdscr, curses, t, has_color, f, found, start=None) -> str:
    from bob import config_files as C
    from bob.tui import fixlog as _fl
    status = ""
    while True:
        head = [(_file_rows(t, [f])[0], "info"), ("", "body")]
        text = None
        if f.role == "bob" and f.state == "absent":
            # v0.50.0 (B-077, B-078) — BOB's bash or apt file, not made yet:
            # a (or e) writes it.
            text = ""
            note = {"sources": "apt_assist_ui.bob_absent", "kernel": "kernel_ui.bob_absent",
                    "grub": "grub_ui.bob_absent"}.get(
                f.tool, "bash_assist_ui.bob_absent")
            body = head + [("  " + t(note, path=str(f.path)), "info")]
        elif f.state != "readable":
            body = head + [("  " + t("config_files.state." + f.state), "warn")]
        else:
            try:
                text = C.read_text(f)
                body = head + file_lines(t, f, text, found)
            except C.ConfigError as exc:
                body = head + [("  " + t(f"config_files.err.{exc.key}", **exc.vars), "warn")]
        keys = _SSH_FILE_KEYS if text is not None and f.kind in ("sshd", "ssh") else \
            _BASH_FILE_KEYS if text is not None and f.tool == "bashrc" else \
            _APT_FILE_KEYS if text is not None and f.tool == "sources" and f.kind.startswith("apt_") else \
            _SAMBA_FILE_KEYS if text is not None and f.tool == "samba" else \
            _CUPS_FILE_KEYS if text is not None and f.tool == "cups" else \
            _KERNEL_FILE_KEYS if text is not None and f.tool == "kernel" else \
            _GRUB_FILE_KEYS if text is not None and f.tool == "grub" else \
            _NFTABLES_FILE_KEYS if text is not None and f.tool == "nftables" else _FILE_KEYS
        if start is not None:
            # v0.59.0 (B-124) — reached from the audit screen's edit list: open
            # the assist once, positioned on the directive the finding names.
            # ssh/cups/kernel carry a form that can land on a row; samba (a line)
            # and grub (its own flow) just show the file. Cleared after one pass.
            did = False
            if text is not None and f.kind in ("sshd", "ssh"):
                from bob.tui import ssh_assist as SA
                status = SA.assist(stdscr, curses, t, has_color, f, text, start=start)
                did = True
            elif text is not None and f.tool == "cups":
                from bob.tui import cups_assist as CUA
                status = CUA.assist(stdscr, curses, t, has_color, f, text, start=start)
                did = True
            elif text is not None and f.tool == "kernel":
                from bob.tui import kernel_config as KC
                status = KC.assist(stdscr, curses, t, has_color, f, text, start=start)
                did = True
            start = None
            if did:
                f = next((g for g in C.files(f.tool) if g.path == f.path), f)
                found = C.findings(f.tool, t)
                continue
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
        elif act == _keys.ORIGIN and text is not None:
            # v0.59.0 (B-125) — how the file compares to what its package
            # shipped, and r to restore that original.
            status = _origin(stdscr, curses, t, has_color, f)
            f = next((g for g in C.files(f.tool) if g.path == f.path), f)
        elif act == _keys.KNOWLEDGE and text is not None and f.tool == "bashrc":
            from bob.tui import bash_knowledge as BK
            status = BK.for_line(stdscr, curses, t, has_color, f, text)
        elif act == _keys.KNOWLEDGE and text is not None and f.tool == "sources":
            from bob.tui import apt_knowledge as AK
            status = AK.for_line(stdscr, curses, t, has_color, f, text)
        elif act == _keys.KNOWLEDGE and text is not None and f.tool == "samba":
            from bob.tui import samba_knowledge as SBK
            status = SBK.for_line(stdscr, curses, t, has_color, f, text)
        elif act == _keys.KNOWLEDGE and text is not None and f.tool == "grub":
            from bob.tui import grub_config as GC
            status = GC.for_line(stdscr, curses, t, has_color, f, text)
        elif act == _keys.KNOWLEDGE and text is not None and f.tool == "kernel":
            from bob.tui import kernel_config as KC
            status = KC.for_line(stdscr, curses, t, has_color, f, text)
        elif act == _keys.KNOWLEDGE and text is not None and f.tool == "cups":
            from bob.tui import cups_knowledge as CUK
            status = CUK.for_line(stdscr, curses, t, has_color, f, text)
        elif act == _keys.KNOWLEDGE and text is not None:
            status = _knowledge(stdscr, curses, t, has_color, f, text)
        elif act == _keys.ASSIST and text is not None and f.tool == "bashrc":
            # v0.50.0 (B-077) — bash's assisted edit (bob/tui/bash_assist.py).
            from bob.tui import bash_assist as BA
            status = BA.assist(stdscr, curses, t, has_color, f, text)
            f = next((g for g in C.files(f.tool) if g.path == f.path), f)
        elif act == _keys.ASSIST and text is not None and f.tool == "sources":
            # v0.50.0 (B-078) — apt's assisted edits (bob/tui/apt_assist.py).
            status = _apt_assist(stdscr, curses, t, has_color, f, text)
            f = next((g for g in C.files(f.tool) if g.path == f.path), f)
        elif act == _keys.ASSIST and text is not None and f.tool == "samba":
            # v0.50.0 (B-079) — Samba's assisted edit, the section of a line
            # (bob/tui/samba_assist.py).
            from bob.tui import samba_assist as SBA
            status = SBA.for_line(stdscr, curses, t, has_color, f, text)
            f = next((g for g in C.files(f.tool) if g.path == f.path), f)
        elif act == _keys.ASSIST and text is not None and f.tool == "grub":
            # v0.51.0 — GRUB's assisted edits (bob/tui/grub_config.py).
            from bob.tui import grub_config as GC
            status = GC.assist_file(stdscr, curses, t, has_color, f, text)
            f = next((g for g in C.files(f.tool) if g.path == f.path), f)
        elif act == _keys.ASSIST and text is not None and f.tool == "kernel":
            # v0.51.0 — the kernel's assisted edits (bob/tui/kernel_config.py).
            from bob.tui import kernel_config as KC
            status = KC.assist(stdscr, curses, t, has_color, f, text)
            f = next((g for g in C.files(f.tool) if g.path == f.path), f)
        elif act == _keys.ASSIST and text is not None and f.tool == "cups":
            # v0.51.0 — CUPS's assisted edit (bob/tui/cups_assist.py).
            from bob.tui import cups_assist as CUA
            status = CUA.assist(stdscr, curses, t, has_color, f, text)
            f = next((g for g in C.files(f.tool) if g.path == f.path), f)
        elif act == _keys.ASSIST and text is not None and f.tool == "nftables":
            # v0.59.0 (B-126 lot 1) — the nftables rule screen (the closed
            # catalogue, each rule added to or reverted from the file).
            from bob.tui import nftables_config as NFC
            status = NFC.rules_list(stdscr, curses, t, has_color, f, text)
            f = next((g for g in C.files(f.tool) if g.path == f.path), f)
        elif act == _keys.ASSIST and text is not None:
            # v0.48.0 (B-071) — the assisted edit (bob/tui/ssh_assist.py).
            from bob.tui import ssh_assist as SA
            status = SA.assist(stdscr, curses, t, has_color, f, text)
            f = next((g for g in C.files(f.tool) if g.path == f.path), f)
        if act in (_keys.CONFIG_EDIT, _keys.COPIES, _keys.ASSIST, _keys.ORIGIN):
            # v0.48.0 — the findings measured again after a write (e, a copy
            # restored, the form): measured on Ubuntu 26.04 (5 December 2026),
            # "MaxAuthTries = 6" stayed beside the line just set to 5.
            # v0.59.0 (B-125) — and after an origin restore.
            found = C.findings(f.tool, t)


def _apt_assist(stdscr, curses, t, has_color, f, text: str) -> str:
    """a in an apt file's view: apt.conf — the form of BOB's file; a sources
    file — the entry of a line; preferences — the pins."""
    from bob import apt_knowledge as K
    from bob.tui import _chrome
    from bob.tui import apt_assist as AA
    from bob.tui import apt_knowledge as AK
    if f.kind == "apt_conf":
        return AA.settings_form(stdscr, curses, t, has_color)
    if f.kind == "apt_prefs":
        return AK.pins_list(stdscr, curses, t, has_color)
    path = str(f.path)
    ents = K.parse_deb822(path, text) if path.endswith(".sources") else K.parse_list(path, text)
    if not ents:
        return _chrome.info(t("apt_kb_ui.no_entry"))
    # v0.50.0 (asked by the user, 11 December 2026) — the line chosen among
    # those that say something, never its number typed (bob/tui/pick.py);
    # Esc on the entry's form comes back to the list, read again (pick.browse).
    from bob import config_files as C
    from bob.tui import pick

    def opened(number: int, text: str) -> str:
        ents = K.parse_deb822(path, text) if path.endswith(".sources") else K.parse_list(path, text)
        e = next((e for e in ents if e.number <= number <= max(e.end, e.number)), None)
        if e is None:
            return _chrome.refused(t("apt_kb_ui.line_no_entry", number=number))
        return AA.entry_form(stdscr, curses, t, has_color, e)
    return pick.browse(stdscr, curses, t, has_color, _title(t, t(f"config_files.tool.{f.tool}"), path),
                       lambda: C.read_text(next((g for g in C.files(f.tool) if g.path == f.path), f)), opened,
                       tones=line_tones(t, f))


def _knowledge(stdscr, curses, t, has_color, f, text: str) -> str:
    """v0.48.0 (B-070) — the number of a line, then the panel of the
    directive it sets (bob/tui/ssh_knowledge.py)."""
    from bob import ssh_knowledge as K
    from bob.tui import _chrome
    from bob.tui import ssh_knowledge as SK
    lines = text.splitlines()
    # v0.50.0 (asked by the user, 11 December 2026) — the line chosen among
    # those that say something, never its number typed (bob/tui/pick.py).
    from bob.tui import pick
    from bob.tui.config import _title as config_title
    # v0.50.0 — Esc on the panel comes back to the list (pick.browse).
    def opened(number: int, text: str) -> str:
        parsed = K.parse_line(lines[number - 1])
        if parsed is None:
            return _chrome.refused(t("ssh_kb_ui.line_empty", number=number))
        side = "sshd" if f.kind == "sshd" else "ssh"
        line = K.Line(str(f.path), number, lines[number - 1], parsed[0], parsed[1])
        return SK.show(stdscr, curses, t, has_color, side, parsed[0], line)
    return pick.browse(stdscr, curses, t, has_color, config_title(t, t(f"config_files.tool.{f.tool}"), str(f.path)), text, opened,
                       comments="#", tones=line_tones(t, f))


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
    if f.state in ("unreadable", "not_regular") or (f.state == "absent" and not f.own and f.role != "bob"):
        return _chrome.refused(t("config_ui.cannot_edit", path=str(f.path), state=t("config_files.state." + f.state)))
    shells = _shells_before(f)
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
        return _after(stdscr, curses, t, f, out, said, shells)


def _shells_before(f) -> "tuple[str, dict] | None":
    """v0.50.0 (B-077) — before a bash file is written from here: its text,
    and whether a new login shell and a new terminal shell start (the same
    test runs after the write)."""
    if f.tool not in ("bashrc", "sources", "samba"):
        return None
    from bob import config_files as C
    try:
        base = C.read_text(f) if f.state != "absent" else ""
    except C.ConfigError:
        base = None
    if base is None:
        return None
    if f.tool == "samba":
        # v0.50.0 (B-079) — and whether testparm loads the files.
        from bob.tui import samba_assist as SBA
        return base, SBA.check_now()
    if f.tool == "sources":
        # v0.50.0 (B-078) — and whether apt reads its files.
        from bob import apt_knowledge as AK
        return base, AK.check_all()
    from bob import bash_knowledge as K
    return base, K.start_all()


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


def _after(stdscr, curses, t, f, out, said: "list[str]", shells: "tuple[str, dict] | None" = None) -> str:
    """The outcome of a write; the reload proposed, run only when confirmed.
    v0.50.0 — a bash file: new shells started (bob/tui/bash_assist.py)."""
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
    if f.tool == "sources" and shells is not None:
        # v0.50.0 (B-078) — every apt file written here: apt asked to read
        # its files again, the former text back at once if it no longer does.
        import curses as _c
        from bob.tui import apt_assist as AA
        return AA.after_write(stdscr, curses, t, _c.has_colors(), f, shells[0], "", shells[1], done)
    if f.tool == "bashrc" and shells is not None:
        # v0.50.0 (B-077, decided with the user, 6 December 2026) — every
        # bash file written here: a new shell started, the former text back
        # at once if it no longer starts.
        import curses as _c
        from bob import config_files as C
        from bob.tui import bash_assist as BA
        try:
            new = C.read_text(next((g for g in C.files(f.tool) if g.path == f.path), f))
        except C.ConfigError:
            new = ""
        return BA.after_write(stdscr, curses, t, _c.has_colors(), f, shells[0], new, shells[1], done)
    if f.kind == "sshd":
        # v0.48.0 (B-071, the user, 5 December 2026) — every sshd file
        # written here reloads with the timed rollback armed first.
        import curses as _c
        from bob.tui import ssh_assist as SA
        return SA.guarded_reload(stdscr, curses, t, _c.has_colors(), f, done)
    if f.tool == "nftables":
        # v0.59.0 (B-126 lot 3) — the script loaded live (nft -f) under a
        # ruleset rollback armed first; the file edit holds at boot anyway.
        import curses as _c
        from bob.tui import nftables_config as NFC
        return NFC.apply_live(stdscr, curses, t, _c.has_colors(), f, done)
    if f.tool == "samba" and shells is not None:
        # v0.50.0 (B-079, decided with the user, 6 December 2026) — every
        # Samba file written here: testparm reads the files again, the former
        # text back at once if it no longer loads them; then the reload.
        import curses as _c
        from bob.tui import samba_assist as SBA
        return SBA.after_write(stdscr, curses, t, _c.has_colors(), f, shells[1], done)
    return propose_reload(stdscr, curses, t, f, done)


def propose_reload(stdscr, curses, t, f, done: str) -> str:
    """The reload of *f*'s daemon proposed, run only when confirmed; *done*
    the status so far."""
    from bob import config_files as C
    from bob.tui import _chrome
    command, note = C.reload_for(f)
    # v0.56.0 (B-113) — beyond the reload, the change that holds only after a
    # reboot (a regenerated grub.cfg) says so, uniformly, on every screen.
    reboot = C.reboot_note(f)
    tail = (" " + t(f"config_files.{reboot}")) if reboot else ""
    # v0.51.0 — a restart said a restart (cups.service cannot reload).
    word = "restart" if command and "restart" in command else \
        "apply" if command and command[:2] == ["sysctl", "--system"] else \
        "generate" if command and command[0] in ("update-grub", "grub-mkconfig", "grub2-mkconfig") else "reload"
    if command and _chrome.ask_confirm(stdscr, curses, t, t(f"config_ui.{word}_ask", command=" ".join(command))):
        reload_said: "list[str]" = []
        code, last = C.run_reload(f.tool, command, say=reload_said.append)
        done = " ".join([done] + [x.strip() for x in reload_said])
        if code != 0:
            return _chrome.refused(done + " " + t(f"config_ui.{word}_failed", code=code, last=last))
        return _chrome.done(done + " " + t({"reload": "config_ui.reloaded", "restart": "config_ui.restarted",
                                            "apply": "config_ui.applied", "generate": "config_ui.generated"}[word]) + tail)
    return _chrome.done(done + (" " + t(f"config_files.{note}") if note else "") + tail)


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
            # v0.50.0 — in columns (the account was cut to 12 and the rest
            # followed it), the account in the accounts' colour.
            from bob import _names
            from bob import _columns
            body = [("  " + line, "body") for line in _columns.table(
                [[c.at[:16].replace("T", " "), _names.mark(c.by), t("config_files.copy_op." + c.op),
                  t("config_ui.bytes", count=c.size)] for c in kept])]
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
            lines = [("  " + ln, "raw") for ln in text.splitlines()]      # v0.50.0 — a file: never coloured
            _fl._read(stdscr, curses, t, _title(t, c.name), lines, _READ_KEYS, has_color, topic="config_copy")
        elif act == _keys.COMPARE:
            try:
                diff = C.compare(f, c)
            except C.ConfigError as exc:
                status = _chrome.refused(t(f"config_files.err.{exc.key}", **exc.vars))
                continue
            lines = compare_lines(t, diff)
            _fl._read(stdscr, curses, t, _title(t, c.name, t("config_ui.compare_title")), lines, _READ_KEYS,
                      has_color, topic="config_copy")
        elif act == _keys.RESTORE:
            if not _chrome.ask_confirm(stdscr, curses, t, t("config_ui.confirm_restore", at=c.at[:16].replace("T", " "),
                                                             path=str(f.path))):
                status = _chrome.info(t("tui.cancelled"))
                continue
            said: "list[str]" = []
            shells = _shells_before(f)
            try:
                out = C.restore(f, c, t, ask=_asker(stdscr, t), say=said.append)
            except C.ConfigError as exc:
                status = _chrome.refused(t(f"config_files.err.{exc.key}", **exc.vars))
                continue
            if out.kind == "refused":
                _refused_read(stdscr, curses, t, has_color, f, out.lines)
                status = _chrome.refused(t("config_ui.not_written", path=str(f.path)))
            else:
                status = _after(stdscr, curses, t, f, out, said, shells)


def _origin_body(t, view) -> "list[tuple[str, str]]":
    """What the origin panel shows for *view*: the drift and the diff to the
    package original when there is one, else the one line that says why not."""
    if view.state == "drifted" and view.available:
        src = t("config_ui.origin_src." + view.source) if view.source else view.source
        return [("  " + t("config_ui.origin_drifted", package=view.package or "?"), "warn"),
                ("  " + t("config_ui.origin_source", source=src, detail=view.detail), "info"),
                ("", "body")] + compare_lines(t, view.diff)
    key = {"pristine": "origin_pristine", "unowned": "origin_unowned",
           "unverifiable": "origin_unverifiable"}.get(view.state, "origin_no_copy")
    tone = "info" if view.state == "pristine" else "warn" if view.state == "drifted" else "body"
    return [("  " + t("config_ui." + key), tone)]


def _origin(stdscr, curses, t, has_color, f) -> str:
    """How *f* compares to what its package shipped (offline): its drift, the
    diff to the original when drifted, and r to restore that original —
    validated and the current text kept as a copy first, as an edit is.
    v0.59.0 (B-125, lot 3)."""
    from bob import config_files as C
    from bob.tui import _chrome
    from bob.tui import fixlog as _fl
    status = ""
    while True:
        try:
            view = C.origin_view(f)
        except C.ConfigError as exc:
            return _chrome.refused(t(f"config_files.err.{exc.key}", **exc.vars))
        keys = _ORIGIN_RESTORE_KEYS if view.available else _ORIGIN_KEYS
        act = _fl._read(stdscr, curses, t, _title(t, str(f.path), t("config_ui.origin_title")),
                        _origin_body(t, view), keys, has_color, status, topic="config_origin")
        status = ""
        if act == _keys.BACK:
            return ""
        if act == _keys.RESTORE and view.available:
            if not _chrome.ask_confirm(stdscr, curses, t, t("config_ui.confirm_restore_origin", path=str(f.path))):
                status = _chrome.info(t("tui.cancelled"))
                continue
            said: "list[str]" = []
            shells = _shells_before(f)
            try:
                out = C.restore_origin(f.tool, str(f.path), t, ask=_asker(stdscr, t), say=said.append)
            except C.ConfigError as exc:
                status = _chrome.refused(t(f"config_files.err.{exc.key}", **exc.vars))
                continue
            if out.kind == "refused":
                _refused_read(stdscr, curses, t, has_color, f, out.lines)
                status = _chrome.refused(t("config_ui.not_written", path=str(f.path)))
            else:
                status = _after(stdscr, curses, t, f, out, said, shells)
            f = next((g for g in C.files(f.tool) if g.path == f.path), f)


def _refused_read(stdscr, curses, t, has_color, f, lines):
    from bob.tui import fixlog as _fl
    body = _refusal_body(t, f, lines)
    _fl._read(stdscr, curses, t, _title(t, str(f.path)), body, _READ_KEYS, has_color, topic="config_copy")


def text_report(t) -> "list[str]":
    """``bob --manage-config`` without a terminal: what the screen would list;
    editing needs one."""
    from bob import _names
    from bob import config_files as C
    out = [t("config_ui.title"), ""]
    for tool in C.TOOLS:
        out.append(f"{t('config_files.tool.' + tool)}")
        why = C.available(tool)
        if why:
            out.append("  " + t(f"config_files.unavailable.{why}"))
        groups = C.grouped(C.files(tool))
        laid = iter(_file_rows(t, [f for _g, fs in groups for f in fs]))
        for group, fs in groups:
            out.append("  " + t(f"config_ui.group.{group}"))
            out += ["  " + _names.plain(next(laid)) for _f in fs]
        out.append("")
    out += [_copies_line(t), "", t("config_ui.needs_terminal")]
    return out
