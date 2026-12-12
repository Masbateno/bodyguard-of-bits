"""v0.45.0 (B-052) — the notepads screen of ``bob --manage-team``.

One row per notepad — the team's, then each member's — with what *you* may do
with it (the kernel's rules, read from its ACL) and anything wrong with it; a
first row creates what is missing. Enter reads one; ``e`` edits it (root: the
editor runs as you, the change is written to the team journal); ``p`` sets who
may read or write a member's notepad. Without root, reading works and the rest
says the command that opens the screen as root.

Like every module under bob/tui, this one never imports curses at top level.
"""

from __future__ import annotations

import os  # noqa: F401 — kept: tests patch screen.os.geteuid (os is one module)

from bob import _collector
from bob.tui import _keys

_LIST_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.NOTEPAD_EDIT, _keys.PERMS, _keys.HELP) + _keys.NESTED_EXIT
_READ_KEYS = _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT
_PERMS_KEYS = _keys.NAVIGATION + (_keys.TOGGLE, _keys.SUBMIT, _keys.HELP) + _keys.NESTED_EXIT
_ICON = {True: "\U0001f465", False: "\U0001f4d3"}
#: What a repair sets right (its ACL set back); an owner or a file type is not.
_REPAIRABLE = frozenset({"mask", "open_to_all", "acl_gone", "team_out_of_date"})
#: The order Space walks a member's rights (no write without read: editing reads).
_CYCLE = (0, 4, 6)


def _record(t, say):
    from bob import team
    return lambda kind, **data: team._record(t, kind, say=say, **data)


def _err(t, exc) -> str:
    from bob import notepads as N
    from bob.tui import _chrome
    if isinstance(exc, N.NotepadError):
        return _chrome.refused(t(f"notepads.err.{exc.key}", **exc.vars))
    return _chrome.refused(exc.strerror or type(exc).__name__)


def rows(decl, t, who=None) -> "tuple[list[tuple[str, str]], list]":
    """The rows drawn, and what each stands for (a notepad, or "create")."""
    from bob import notepads as N
    from bob import _names
    out: "list[tuple[str, str]]" = []
    targets: list = []
    missing = N.plan(decl)
    if missing:
        out.append(("  ➕ " + t("team_tui.notepads_create", count=len(missing)), "info"))
        targets.append("create")
    pads = [p for p in N.all_pads(decl, who) if p.exists]
    # v0.50.0 — in columns: the rights were padded to a fixed 34.
    from bob import _columns
    laid = _columns.table([[_names.mark(N.label(pad.name, t)), t("team_tui.you_may", rights=N.rights_text(pad.mine, t)),
                            f"{pad.size:>7} B",
                            "⚠ " + "; ".join(t(f"notepads.problem.{p}") for p in pad.problems) if pad.problems else ""]
                           for pad in pads])
    for pad, line in zip(pads, laid, strict=True):
        out.append((f"  {_ICON[pad.is_team]} {line}", "warn" if pad.problems else "body"))
        targets.append(pad)
    if not targets:
        out.append(("  " + t("team_tui.notepads_none"), "body"))
    return out, targets


def _suspended(stdscr, curses, job):
    """Run *job* with the screen handed back to the terminal (the editor)."""
    curses.def_prog_mode()
    curses.endwin()
    try:
        return job()
    finally:
        curses.reset_prog_mode()
        stdscr.refresh()


def _read(stdscr, curses, t, has_color, pad) -> str:
    from bob import notepads as N
    from bob.tui import _chrome
    from bob.tui import fixlog as _fl
    if not pad.is_team and not pad.mine & N.R:
        # v0.50.0 (asked by the user, 11 December 2026) — a member's notepad is
        # private to its owner until the owner or the master gives a right
        # (B-052): said, where the kernel's "Permission denied" named neither.
        return _chrome.refused(t("notepads.err.private", notepad=N.label(pad.name, t), account=pad.name))
    try:
        text = N.read_text(pad.name)
    except N.NotepadError as exc:
        return _err(t, exc)
    # v0.50.0 — a notepad's text is a file's: shown as it is, never coloured ("raw").
    lines = [("  " + ln, "raw") for ln in text.splitlines()] or [("  " + t("notepads.edit.unchanged",
                                                                          notepad=N.label(pad.name, t)), "body")]
    title = "  bob --manage-team    " + N.label(pad.name, t)
    scroll = 0
    while True:
        h, w = stdscr.getmaxyx()
        body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, _READ_KEYS, w))
        _fl._draw(stdscr, curses, t, title, lines, _READ_KEYS, has_color, scroll, None, "")
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _READ_KEYS)
        from bob.tui import _help
        if _help.handled(act, stdscr, curses, t, has_color, 'notepad_read'):
            continue
        if act == _keys.BACK:
            return ""
        if act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            last = max(0, len(lines) - body_h)
            scroll = min(last, max(0, _fl._move(curses, act, ch, scroll, list(range(last + 1)), body_h)))


def _create(stdscr, curses, t, decl) -> str:
    from bob import notepads as N
    from bob.tui import _chrome
    from bob.tui.team import _Context
    if not _collector.privileged():   # v0.46.0: root, or the child of a split
        return _chrome.refused(t("notepads.err.needs_root") + _keys.root_hint(t))
    ctx = _Context(stdscr, curses, t)
    try:
        # v0.46.0 — the perimeter and the confirmation are root's (B-055 step 4)
        done = N.setup_asked(decl, t, _record(t, ctx.say), ask=ctx.ask, say=ctx.say)
    except (N.NotepadError, OSError) as exc:
        return _err(t, exc)
    return ctx.status(done or [], t("team_wizard.cancelled"))


def _edit(stdscr, curses, t, pad) -> str:
    from bob import notepads as N
    from bob.tui import _chrome
    from bob.tui.team import _Context
    if not _collector.privileged():   # v0.46.0: root, or the child of a split
        return _chrome.refused(t("notepads.err.needs_root") + _keys.root_hint(t))
    ctx = _Context(stdscr, curses, t)
    try:
        said = _suspended(stdscr, curses, lambda: N.edit(pad.name, t, _record(t, ctx.say)))
    except (N.NotepadError, OSError) as exc:
        return _err(t, exc)
    return ctx.status([said], t("team_wizard.cancelled"))


def _perms(stdscr, curses, t, has_color, decl, pad) -> str:
    """Who may read or write a member's notepad: Space walks a row's rights,
    Enter applies the rows changed; the screen stays (CONVENTIONS.md)."""
    import pwd
    from bob import notepads as N
    from bob.tui import _chrome
    from bob.tui import fixlog as _fl
    from bob.tui.team import _Context
    if not _collector.privileged():   # v0.46.0: root, or the child of a split
        return _chrome.refused(t("notepads.err.needs_root") + _keys.root_hint(t))
    fixable = [p for p in pad.problems if p in _REPAIRABLE]
    if fixable and pad.exists:
        # v0.45.0 — measured on the real Fedora: a mask cut by the owner's
        # chmod cannot be repaired by changing a right that does not change.
        ctx = _Context(stdscr, curses, t)
        if ctx.ask(t("team_tui.repair_confirm", notepad=N.label(pad.name, t),
                     problems="; ".join(t(f"notepads.problem.{p}") for p in fixable))):
            try:
                said = N.repair_asked(pad.name, decl, t, _record(t, ctx.say), ask=ctx.ask, say=ctx.say)
            except (N.NotepadError, OSError) as exc:
                return _err(t, exc)
            return ctx.status([said] if said else [], t("team_wizard.cancelled"))
        return _chrome.info(t("team_wizard.cancelled"))
    if pad.is_team:
        return _chrome.info(t("notepads.err.team_follows_team"))
    others = [a for a in N.members(decl) if a != pad.name]
    if not others:
        return _chrome.info(t("team_tui.perms_nothing"))
    ctx = _Context(stdscr, curses, t)

    def current():
        now = N.look(pad.name, decl)
        found = {}
        for a in others:
            try:
                uid = pwd.getpwnam(a).pw_uid
            except KeyError:
                continue
            found[a] = now.acl.users.get(uid, 0) & (N.R | N.W)
        return found
    chosen = current()
    title = "  bob --manage-team    " + t("team_tui.perms_title", notepad=N.label(pad.name, t))
    status = _chrome.info(t("team_tui.perms_hint"))
    cursor = 0
    width = max(len(a) for a in others)
    while True:
        h, w = stdscr.getmaxyx()
        body = [(f"  {a:<{width}}  {N.rights_text(chosen.get(a, 0), t)}", "body") for a in others]
        body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, _PERMS_KEYS, w))
        _fl._draw(stdscr, curses, t, title, body, _PERMS_KEYS, has_color,
                  _fl._follow(cursor, 0, body_h), cursor, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _PERMS_KEYS)
        from bob.tui import _help
        if _help.handled(act, stdscr, curses, t, has_color, 'notepad_perms'):
            continue
        if act == _keys.BACK:
            return ""
        if act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor = _fl._move(curses, act, ch, cursor, list(range(len(others))), body_h)
        elif act == _keys.TOGGLE:
            a = others[cursor]
            now = chosen.get(a, 0)
            chosen[a] = _CYCLE[(_CYCLE.index(now) + 1) % len(_CYCLE)] if now in _CYCLE else 0
        elif act == _keys.SUBMIT:
            before = current()
            changes = {a: chosen.get(a, 0) for a in others if chosen.get(a, 0) != before.get(a, 0)}
            try:
                # v0.46.0 — the perimeter is root's, asked once per Enter (B-055 step 4)
                done = N.set_rights_asked(pad.name, changes, decl, t, _record(t, ctx.say),
                                          ask=ctx.ask, say=ctx.say) if changes else []
            except (N.NotepadError, OSError) as exc:
                status = _err(t, exc)
            else:
                status = ctx.status(done or [], t("team_wizard.cancelled"))
            chosen = current()


def run(stdscr, curses, t, has_color) -> str:
    """The notepads list, until Esc; the status line it leaves."""
    from bob import team
    from bob.tui import _chrome
    from bob.tui import fixlog as _fl
    try:
        decl = team.load()
    except team.TeamError as exc:
        return _chrome.refused(t(f"team.err.{exc.key}", **exc.vars))
    if decl is None:
        return _chrome.refused(t("notepads.err.no_team"))
    title = "  bob --manage-team    " + t("team_tui.notepads_title")
    status = _chrome.info(t("team_tui.notepads_limits"))
    cursor = 0
    while True:
        body, targets = rows(decl, t)
        # v0.50.0 (B-047, decided with the user, 11 December 2026) — the secret
        # notepad first: its entries encrypted through pass (bob/tui/secret.py).
        body = [("  \U0001f510 " + t("secret.row"), "body")] + body
        targets = ["secret"] + targets
        h, w = stdscr.getmaxyx()
        body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, _LIST_KEYS, w))
        cursor = min(cursor, max(0, len(targets) - 1))
        _fl._draw(stdscr, curses, t, title, body, _LIST_KEYS, has_color,
                  _fl._follow(cursor, 0, body_h), cursor if targets else None, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _LIST_KEYS)
        from bob.tui import _help
        if _help.handled(act, stdscr, curses, t, has_color, 'notepads'):
            continue
        if act == _keys.BACK:
            return ""
        if act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor = _fl._move(curses, act, ch, cursor, list(range(len(targets))), body_h)
            continue
        if not targets:
            continue
        target = targets[cursor]
        if target == "secret":
            if act == _keys.SELECT:
                from bob.tui import secret
                status = secret.run(stdscr, curses, t, has_color)
            continue
        if target == "create":
            if act == _keys.SELECT:
                status = _create(stdscr, curses, t, decl)
            continue
        if act == _keys.SELECT:
            status = _read(stdscr, curses, t, has_color, target)
        elif act == _keys.NOTEPAD_EDIT:
            status = _edit(stdscr, curses, t, target)
        elif act == _keys.PERMS:
            status = _perms(stdscr, curses, t, has_color, decl, target)
        try:
            decl = team.load() or decl
        except team.TeamError:
            pass
