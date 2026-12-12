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
#: v0.51.0 — the grid of every member's rights: ↑↓ a member, ←→ a notepad.
_PERMS_KEYS = _keys.NAVIGATION + (_keys.labelled(_keys.PEER, "notepad"), _keys.labelled(_keys.TOGGLE, "rights"),
                                  _keys.SUBMIT, _keys.HELP) + _keys.NESTED_EXIT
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
    """p on a notepad: a repair first when its ACL needs one; then the grid of
    every member's rights on every notepad, the cursor on this one's column."""
    from bob import notepads as N
    from bob.tui import _chrome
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
    return grid(stdscr, curses, t, has_color, decl, pad.name)


# --------------------------------------------------------------------------
# v0.51.0 — every member's rights on every notepad, on one screen
# --------------------------------------------------------------------------
# Asked by the user (12 December 2026): "attribuer les droits à tous les
# utilisateurs d'un coup ou à chacun indépendamment, mais sur un seul écran",
# then "il faut que dans le même écran on puisse établir les permissions bloc-
# notes de tous le monde vers tous les blocs-notes". A row per member (who
# reads), a column per member's notepad; the first row ("All users") and the
# first column ("All notepads") set a whole column, a whole row, the corner
# everything. Space walks a cell's rights; on a row or column of all, it walks
# them together — from no access where they differ. Enter applies the cells
# changed, notepad by notepad (each behind its owner's perimeter).

_OWN = "own"


def _cell_text(t, rights) -> str:
    """A cell's short text: no access, read, read and write, their own
    notepad, or several rights that differ."""
    from bob import notepads as N
    if rights == _OWN:
        return t("team_tui.grid.own")
    if rights is None:
        return t("team_tui.grid.mixed")
    return t("team_tui.grid." + ("rw" if rights & N.W and rights & N.R else "r" if rights & N.R else "none"))


def grid_rights(decl, owners: "list[str]", readers: "list[str]") -> "dict[tuple[str, str], int]":
    """{(reader, owner): rights} as each notepad's ACL holds them now (the
    owner's own cell left out)."""
    from bob import notepads as N
    out: "dict[tuple[str, str], int]" = {}
    for owner in owners:
        acl = N.look(owner, decl).acl
        for reader in readers:
            if reader == owner:
                continue
            ids = N._ids(reader)
            out[(reader, owner)] = (acl.users.get(ids[0], 0) if ids and acl else 0) & (N.R | N.W)
    return out


def grid(stdscr, curses, t, has_color, decl, start: str = "") -> str:
    """The rights of every member on every member's notepad; the screen
    stays until Esc (CONVENTIONS.md)."""
    from bob import notepads as N
    from bob.tui import _chrome
    from bob.tui import fixlog as _fl
    from bob.tui.team import _Context
    readers = N.members(decl)
    pads = {p.name: p for p in N.all_pads(decl) if not p.is_team and p.exists}
    owners = [a for a in readers if a in pads]
    if not owners or len(readers) < 2:
        return _chrome.info(t("team_tui.perms_nothing"))
    ctx = _Context(stdscr, curses, t)
    chosen = grid_rights(decl, owners, readers)
    # The first row and column: all users, all notepads (when there are several).
    rows: list = ([None] if len(readers) > 1 else []) + readers
    cols: list = ([None] if len(owners) > 1 else []) + owners
    r = rows.index(readers[0])
    c = cols.index(start) if start in cols else cols.index(owners[0])
    left = 0
    title = "  bob --manage-team    " + t("team_tui.grid_title")
    status = _chrome.info(t("team_tui.grid_hint"))

    def scope(reader, owner) -> "list[tuple[str, str]]":
        return [(x, o) for x in ([reader] if reader else readers) for o in ([owner] if owner else owners)
                if x != o]

    def value(reader, owner):
        cells = scope(reader, owner)
        if not cells:
            return _OWN
        found = {chosen[k] for k in cells}
        return found.pop() if len(found) == 1 else None
    label_all_users = t("team_tui.perms_all", count=len(readers))
    label_all_pads = t("team_tui.grid_all_pads", count=len(owners))
    lw = max(len(x) for x in [label_all_users] + readers)
    widths = [max(len(label_all_pads if o is None else ("⚠ " if pads[o].problems else "") + o),
                  *(len(_cell_text(t, v)) + 2 for v in (0, N.R, N.R | N.W, None, _OWN))) for o in cols]
    while True:
        h, w = stdscr.getmaxyx()
        # The columns shown: from *left*, as many as the width holds, the cursor's among them.
        room = max(1, w - lw - 6)
        left = min(left, c)
        while sum(widths[left:c + 1]) + 2 * (c - left) > room and left < c:
            left += 1
        shown = [left]
        while shown[-1] + 1 < len(cols) and sum(widths[left:shown[-1] + 2]) + 2 * (len(shown)) <= room:
            shown.append(shown[-1] + 1)
        more_left, more_right = left > 0, shown[-1] < len(cols) - 1

        def head_of(i):
            o = cols[i]
            return label_all_pads if o is None else ("⚠ " if pads[o].problems else "") + o
        head = "  " + " " * lw + ("  ‹" if more_left else "   ") + "  ".join(
            head_of(i).center(widths[i]) for i in shown) + (" ›" if more_right else "")
        # The legend wrapped: measured in the bench (12 December 2026), cut at
        # the edge of a 130-column terminal.
        body = _fl._wrap([("  " + t("team_tui.grid_legend", own=t("team_tui.grid.own"),
                                    mixed=t("team_tui.grid.mixed"), none=t("team_tui.grid.none"),
                                    r=t("team_tui.grid.r"), rw=t("team_tui.grid.rw")), "info")], w) \
            + [("", "body"), (head, "title")]
        first = len(body)
        for i, reader in enumerate(rows):
            cells = []
            for j in shown:
                text = _cell_text(t, value(reader, cols[j]))
                text = f"[{text}]" if (i, j) == (r, c) else text
                cells.append(text.center(widths[j]))
            label = label_all_users if reader is None else reader
            body.append((f"  {label:<{lw}}   " + "  ".join(cells), "info" if reader is None else "body"))
        problems = [o for o in owners if pads[o].problems]
        if problems:
            body.append(("", "body"))
            for o in problems:
                body.append(("  ⚠ " + t("team_tui.grid_problem", notepad=N.label(o, t), problems="; ".join(
                    t(f"notepads.problem.{p}") for p in pads[o].problems)), "warn"))
        body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, _PERMS_KEYS, w))
        _fl._draw(stdscr, curses, t, title, body, _PERMS_KEYS, has_color,
                  _fl._follow(first + r, 0, body_h), first + r, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _PERMS_KEYS)
        from bob.tui import _help
        if _help.handled(act, stdscr, curses, t, has_color, 'notepad_perms'):
            continue
        if act == _keys.BACK:
            return ""
        if act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            r = _fl._move(curses, act, ch, r, list(range(len(rows))), body_h)
        elif act == _keys.PEER:
            c = min(len(cols) - 1, max(0, c + _keys.side(curses, ch)))
        elif act == _keys.TOGGLE:
            now = value(rows[r], cols[c])
            if now == _OWN:
                status = _chrome.info(t("team_tui.grid_own_cell", account=rows[r]))
                continue
            after = _CYCLE[(_CYCLE.index(now) + 1) % len(_CYCLE)] if now in _CYCLE else 0
            chosen.update({k: after for k in scope(rows[r], cols[c])})
        elif act == _keys.SUBMIT:
            before = grid_rights(decl, owners, readers)
            said: "list[str]" = []
            for owner in owners:
                changes = {x: chosen[(x, o)] for (x, o) in chosen if o == owner and chosen[(x, o)] != before[(x, o)]}
                if not changes:
                    continue
                try:
                    # each notepad behind its owner's perimeter, asked once per Enter (B-055 step 4)
                    done = N.set_rights_asked(owner, changes, decl, t, _record(t, ctx.say), ask=ctx.ask, say=ctx.say)
                except (N.NotepadError, OSError) as exc:
                    said.append(_err(t, exc))
                    continue
                said += done or []
            status = ctx.status(said, t("team_wizard.cancelled"))
            chosen = grid_rights(decl, owners, readers)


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
