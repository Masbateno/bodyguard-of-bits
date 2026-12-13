"""v0.51.0 (B-076) — ``bob --manage-services``, F8: the services, seen, and
started, stopped, restarted, reloaded, enabled at boot or not.

Decided with the user (12 December 2026) — bob/service_control.py says
what and why. The screens:

- **The menu** (v0.52.0, asked by the user on 13 December 2026: "OpenRC in a
  sub-menu of F8, as systemd"): one entry a service manager — systemd,
  OpenRC —, each saying whether it manages this host's services. Enter or
  its number opens its list; one absent here says so.

- **The list** (the landing screen): one service a row — ● running, ○
  stopped, ✖ failed —, whether it starts at boot, and what BOB knows of it
  (the catalogue's name, "security" for a service the audit expects
  running). By default the installed services (asked by the user the same
  day: a package other than systemd's own owns their unit file, or none —
  laid by hand); ``v`` goes round the views — the services one enables,
  disables or masks and whatever runs, every unit (static ones, templates,
  aliases), the installed ones again —, its label the view it leads to, the
  title the view shown. ``*`` adds the service under the cursor to the
  person's own selection, or removes it (★ in every view): when not empty,
  the first view and the one the list opens on. Enter opens one.
- **A service's sheet**: what systemd says of it, what BOB knows, and the
  keys of what can be done — only those: Space starts or stops it, ``r``
  restarts it, ``c`` reloads its configuration, ``b`` enables or disables it
  at boot. What cannot be done is said, with why. The same keys act on the
  service under the cursor in every view of the list (asked by the user, 12
  December 2026: "available on every screen").
- **Before a command**: the command in full; for one that may cut the access
  or open the machine, what may follow, on a page of its own, then ``x`` and
  a confirmation apart. It runs through the person's own sudo or doas, on
  the terminal (sudo asks its password there; BOB reads none).
- **After a stop of ssh or the network**: ``y`` keeps it (the timer
  stopped), ``n`` starts the service again now, Esc leaves the timer to do
  it at its deadline.

Like every module under bob/tui, this one never imports curses at top level.
"""

from __future__ import annotations

import time

from bob.tui import _keys

#: The list's keys in each view. Asked by the user (12 December 2026): the
#: view shown, at a glance (the title names it), and one key only to go from
#: one view to the next — v, labelled with the view it leads to. Then, the
#: same day: * adds the service under the cursor to the person's selection,
#: or removes it, labelled with what it does on that row.


def _list(next_view: str, pick: "str | None", verbs: "tuple[str, ...]" = (),
          manager: str = "systemd") -> "tuple[str, ...]":
    picking = (_keys.labelled(_keys.SVC_PICK, pick),) if pick else ()
    # v0.52.0 — OpenRC's views have their own words (runlevels, scripts).
    if manager == "openrc" and next_view in ("services", "all"):
        next_view = f"openrc_{next_view}"
    return _keys.NAVIGATION + (_keys.SELECT, _keys.labelled(_keys.SVC_VIEW, next_view)) + picking \
        + (verb_keys(verbs) if verbs else ()) + (_keys.HELP,) + _keys.NESTED_EXIT


#: The views, in the order v goes round them; without a package tool the
#: installed services cannot be told apart and are left out of the round. The
#: person's selection comes first, when it is not empty.
CYCLE = ("installed", "services", "all")
CYCLE_NOPKG = ("services", "all")
#: Banners as the list draws them (the key table reads every label from these).
_LIST_KEYS = _list("services", "add")
_LIST_SERVICES_KEYS = _list("all", "add")
_LIST_ALL_KEYS = _list("mine", "remove")
_LIST_MINE_KEYS = _list("installed", "remove")
_LIST_EMPTY_KEYS = _list("installed", None)
_LIST_RC_SERVICES_KEYS = _list("services", "add", manager="openrc")
_LIST_RC_ALL_KEYS = _list("all", "add", manager="openrc")


def next_view(view: str, tool: str, mine: bool = False) -> str:
    """The view v leads to from *view* (*mine*: the selection is not empty)."""
    cycle = CYCLE if tool else CYCLE_NOPKG
    cycle = ("mine",) + cycle if mine else cycle
    return cycle[(cycle.index(view) + 1) % len(cycle)] if view in cycle else cycle[0]


def list_keys(view: str, tool: str, mine: bool = False, pick: "str | None" = None,
              verbs: "list[str] | tuple[str, ...]" = (), manager: str = "systemd") -> "tuple[str, ...]":
    """The list's keys in *view*: v named after the view it leads to, *
    after what it does on the row under the cursor (none without a row), and
    the keys of the *verbs* that row's service offers."""
    return _list(next_view(view, tool, mine), pick, tuple(verbs), manager)


#: A manager absent here: only help and the way back.
_NONE_KEYS = (_keys.HELP,) + _keys.NESTED_EXIT
#: v0.52.0 — F8's menu: one entry a service manager.
_MENU_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.pick(2), _keys.HELP) + _keys.LANDING_EXIT
#: Every key a service's sheet may announce: each one only when it can act
#: (:func:`sheet_keys`).
#: Enter on a sheet: the button under the cursor pressed.
_PRESS = _keys.labelled(_keys.SELECT, "button")
_SHEET_KEYS = _keys.NAVIGATION + (_PRESS, _keys.labelled(_keys.SVC_SWITCH, "start"), _keys.labelled(_keys.SVC_SWITCH, "stop"),
                                  _keys.SVC_RESTART, _keys.SVC_RELOAD, _keys.labelled(_keys.SVC_BOOT, "enable"),
                                  _keys.labelled(_keys.SVC_BOOT, "disable"), _keys.HELP) + _keys.NESTED_EXIT
#: What may follow a command, read before x runs it.
_COMMAND_KEYS = _keys.NAVIGATION + (_keys.RUN, _keys.HELP) + _keys.NESTED_EXIT
#: After a stop with the timer armed: y keeps it, n starts the service now.
_KEEP_KEYS = (_keys.labelled(_keys.CONFIRM, "keep_stop"), _keys.labelled(_keys.ROLLBACK_NOW, "service"),
              _keys.HELP) + _keys.NESTED_EXIT

#: Off in the test suite (tests/conftest.py), as the team's x and the audit's:
#: whether sudo or doas is on the machine running it must not change the screens.
OFFER_RUN = True
#: An answer later than this after the question: the timer's command is
#: written anew and asked again (its deadline would come early). A seam: _clock.
_LATE = 10.0
_clock = time.monotonic

_GLYPH = {"active": "●", "activating": "●", "reloading": "●", "deactivating": "◐", "failed": "✖"}


def _verb_action(verb: str) -> str:
    return {"start": _keys.labelled(_keys.SVC_SWITCH, "start"),
            "stop": _keys.labelled(_keys.SVC_SWITCH, "stop"),
            "restart": _keys.SVC_RESTART, "reload": _keys.SVC_RELOAD,
            "enable": _keys.labelled(_keys.SVC_BOOT, "enable"),
            "disable": _keys.labelled(_keys.SVC_BOOT, "disable")}[verb]


def verb_keys(verbs) -> "tuple[str, ...]":
    """The keys of the verbs offered, in the sheet's order (Space, r, c, b)."""
    wanted = {_verb_action(verb) for verb in verbs}
    return tuple(a for a in _VERB_ORDER if a in wanted)


def sheet_keys(verbs: "list[str]", pressable: bool = False) -> "tuple[str, ...]":
    """The sheet's keys for the verbs it offers, in :data:`_SHEET_KEYS`' order;
    Enter when a button can be pressed."""
    wanted = set(verb_keys(verbs)) | ({_PRESS} if pressable else set())
    return tuple(a for a in _SHEET_KEYS if a in wanted or a not in _VERB_ACTIONS)


_VERB_ORDER = tuple(a for a in _SHEET_KEYS
                    if a not in _keys.NAVIGATION + (_PRESS, _keys.HELP) + _keys.NESTED_EXIT)
#: What the sheet announces only when it can act: the verbs' keys and Enter.
_VERB_ACTIONS = frozenset(_VERB_ORDER) | {_PRESS}
#: The service under the cursor acted on from the list, as from its sheet
#: (asked by the user, 12 December 2026: "available on every screen").
_LIST_STOP_KEYS = _list("services", "add", ("stop", "restart", "reload", "disable"))
_LIST_START_KEYS = _list("services", "add", ("start", "enable"))


def prefix() -> "list[str] | None":
    """The words before a command: none as root, the person's own sudo or
    doas, None when neither is there (or the suite says so)."""
    from bob import team
    return team.run_prefix() if OFFER_RUN else None


def said(t, key: str, **kw) -> "str | None":
    """*key*'s text, or None when the locales have none.

    v0.52.0 — ``t`` answers a missing key with ``[key]`` (bob/i18n.py); the
    tests of 0.51.0 compared it with the bare key, which it never is: a state
    systemd names and BOB has no word for (``linked``, ``maintenance``) was
    drawn as ``[services_tui.boot.linked]`` instead of systemd's own word."""
    text = t(key, **kw)
    return None if text in (key, f"[{key}]") else text


def text(t, manager: str, key: str, **kw) -> str:
    """``services_tui.<key>`` — OpenRC's own text (``services_tui.openrc.<key>``)
    when the list is OpenRC's and it has one."""
    if manager == "openrc":
        own = said(t, f"services_tui.openrc.{key}", **kw)
        if own is not None:
            return own
    return t(f"services_tui.{key}", **kw)


# ── the menu ─────────────────────────────────────────────────────────────────

_MANAGER_NAME = {"systemd": "systemd", "openrc": "OpenRC"}


def menu_rows(t) -> "list[tuple[str, str]]":
    """One row a service manager, and whether it manages this host's services."""
    from bob import service_control as S
    rows = [("  " + t("services_tui.menu.intro"), "info"), ("", "body")]
    for i, which in enumerate(S.MANAGERS, 1):
        here = S.runs(which)
        rows.append((f"  {i}  {_MANAGER_NAME[which]} — " + t("services_tui.menu." + ("runs" if here else "absent")),
                     "body" if here else "info"))
    return rows


def run(stdscr, config, t, run=None) -> int:
    """F8's menu, the landing screen, until q (Esc: the menu of every wizard)."""
    import curses
    from bob import manage_logs as ml
    from bob import service_control as S
    from bob.tui import _help
    from bob.tui import fixlog as _fl
    try:
        curses.curs_set(0)
    except curses.error:
        pass
    has_color = ml._init_colors_ml()
    title = "  bob --manage-services    " + t("services_tui.title")
    cursor, status = 0, ""
    while True:
        rows = menu_rows(t)
        first = 2          # the intro and a blank line above the entries
        _fl._draw(stdscr, curses, t, title, rows, _MENU_KEYS, has_color, 0, first + cursor, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _MENU_KEYS)
        if _help.handled(act, stdscr, curses, t, has_color, "services_menu"):
            continue
        if act == _keys.QUIT:
            return 0
        if act == _keys.LANG:
            _keys.toggle_language(config)
        elif act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor = _fl._move(curses, act, ch, cursor, list(range(len(S.MANAGERS))), len(S.MANAGERS))
        elif act == _keys.SELECT or (act and act.startswith("pick:")):
            cursor = cursor if act == _keys.SELECT else ch - ord("1")
            which = S.MANAGERS[cursor]
            sub_title = title + "  ›  " + _MANAGER_NAME[which]
            if S.runs(which):
                status = listing(stdscr, curses, t, has_color, sub_title, which, run)
            else:
                _no_manager(stdscr, curses, t, has_color, sub_title, which)


# ── the list ─────────────────────────────────────────────────────────────────

def _active(unit) -> str:
    """Its state: a unit systemd has not loaded is stopped (``systemctl
    show`` says ``inactive`` of it)."""
    return unit.active or "inactive"


def glyph(unit) -> str:
    return _GLYPH.get(unit.active, "○")


def state_text(t, active: str, sub: str = "") -> str:
    """The state in words: running, stopped, failed… (systemd's own word
    when BOB has none for it)."""
    words = said(t, f"services_tui.state.{active or 'unloaded'}") or active
    return f"{words} ({sub})" if sub and sub not in ("running", "dead", "exited", "failed") else words


def boot_text(t, file_state: str) -> str:
    """Whether it starts at boot, in words (systemd's own word otherwise)."""
    if not file_state:
        return t("services_tui.boot.none")
    return said(t, f"services_tui.boot.{file_state}") or file_state


def count_text(t, shown, units) -> str:
    """How many are shown, of how many systemd knows — and how many of the
    person's selection it does not know here (shown, not among its own)."""
    absent = sum(1 for u in shown if u.absent)
    manager = next((u.manager for u in units), "systemd")
    said = text(t, manager, "count", shown=len(shown), total=len(units))
    return said + " — " + t("services_tui.absent_count", count=absent) if absent else said


def _row_state(t, unit) -> str:
    return t("services_tui.absent") if unit.absent else state_text(t, _active(unit))


def _row_boot(t, unit) -> str:
    if unit.absent:
        return ""
    if unit.manager == "openrc":
        # Not "not at boot": a script in no runlevel may still start at boot,
        # needed by another (fsck, localmount: measured on Alpine 3.24).
        return unit.runlevels or t("services_tui.openrc.in_no_runlevel")
    return boot_text(t, unit.file_state)


def list_rows(t, units, by_name, width: int, mine=()) -> "list[tuple[str, str]]":
    """One row a service: its number, ● ○ ✖, ★ when in the person's
    selection, its name, its state, whether it starts at boot, what BOB
    knows of it."""
    from bob import service_control as S
    from bob.registry import shown_label
    name_w = min(max((len(u.name) for u in units), default=10), max(20, width // 3))
    state_w = max((len(_row_state(t, u)) for u in units), default=8)
    boot_w = max((len(_row_boot(t, u)) for u in units), default=8)
    rows = []
    for i, u in enumerate(units, 1):
        marks = []
        entry = S.known(u.name, None, by_name)
        if entry is not None:
            marks.append(shown_label(entry.label, t))
        if S.security(u.name):
            marks.append(t("services_tui.mark_security"))
        name = u.name if len(u.name) <= name_w else u.name[: name_w - 1] + "…"
        star = "★" if u.name in mine else " "
        line = (f"  {i:>3}  {glyph(u)} {star} {name:<{name_w}}  {_row_state(t, u):<{state_w}}  "
                f"{_row_boot(t, u):<{boot_w}}  {' · '.join(marks)}").rstrip()
        kind = "alert" if u.active == "failed" else ("warn" if u.absent else "body")
        rows.append((line, kind))
    return rows


def loading_steps(t, tool: str, manager: str = "systemd") -> "list[str]":
    """What the list reads before it can be drawn, one line a step: the
    services and their state, then — with a package tool — each one's file
    and the package that installed it (OpenRC: its script, whose path is
    known — no step to read it)."""
    if manager == "openrc":
        steps = [t("services_tui.openrc.loading.units")]
        return steps + ([t("services_tui.openrc.loading.owners", tool=tool)] if tool else [])
    steps = [t("services_tui.loading.units")]
    if tool:
        steps += [t("services_tui.loading.files"), t("services_tui.loading.owners", tool=tool)]
    return steps


def loading(stdscr, curses, t, has_color, title: str, steps: "list[str]", current: int) -> None:
    """v0.52.0 — what BOB is reading, drawn before each step of it.

    Asked by the user (13 December 2026): the list opened on about five
    seconds of a black screen. Measured the same day on the user's machine
    (343 units): systemctl's two lists 1.2 s, systemctl show of each file
    1.5 s, dpkg-query 2.3 s. Each step is named by the command that runs it,
    ✔ once done, ▸ while it runs. No key is announced and none is read: the
    screen goes on by itself."""
    from bob.tui import fixlog as _fl
    body = [("", "body"), ("  " + t("services_tui.loading.head"), "info"), ("", "body")]
    for i, text in enumerate(steps):
        mark = "✔" if i < current else ("▸" if i == current else " ")
        body.append((f"  {mark} {text}", "body" if i <= current else "info"))
    _fl._draw(stdscr, curses, t, title, body, (), has_color, 0, None, "")


def _read(S, manager: str, run, draw=None):
    """The list and its owners: (units, error, packages, tool). *draw(step)*
    draws the loading screen before each step."""
    draw = draw or (lambda step: None)
    draw(0)
    if manager == "openrc":
        units, error = S.rc_listing(run)
        if error or not S.package_tool():
            return units, error, {}, ""
        draw(1)
        packages, tool = S.rc_installed(units, run)
        return units, error, packages, tool
    units, error = S.listing(run)
    # Without a package tool, installed() would read every unit's file for
    # nothing (systemctl show, 1.5 s measured) and answer ({}, ""): not asked.
    if not error and S.package_tool():
        draw(1)
        packages, tool = S.installed(units, run, step=lambda: draw(2))
        return units, error, packages, tool
    return units, error, {}, ""


def listing(stdscr, curses, t, has_color, title: str, manager: str = "systemd", run=None) -> str:
    """The services *manager* manages here, until Esc (back to F8's menu)."""
    from bob import service_control as S
    from bob.tui import fixlog as _fl
    by_name = S.catalogue()
    cursor, scroll, status = 0, 0, ""
    steps = loading_steps(t, S.package_tool(), manager)
    units, error, packages, tool = _read(
        S, manager, run, lambda step: loading(stdscr, curses, t, has_color, title, steps, step))
    selection = S.load_selection()
    home = "mine" if selection.names else ("installed" if tool else "services")
    view = home
    words = prefix()
    # What systemd says of the service under the cursor, read once a row
    # (forgotten after a command: it may change more than one).
    said_of: "dict[str, dict[str, str]]" = {}
    while True:
        shown = S.visible(units, view, packages, selection.names)
        cursor = min(cursor, max(0, len(shown) - 1))
        # * is offered on a row, and only when the selection was read (never
        # written over a file BOB could not read).
        pick = None if not shown or selection.error else (
            "remove" if shown[cursor].name in selection.names else "add")
        unit = shown[cursor] if shown else None
        d: "dict[str, str]" = {}
        if unit is not None and not unit.absent and words is not None:
            d = said_of.setdefault(unit.name, S.details_of(manager, unit.name, run))
        verbs = S.offered(d, unit.name) if d else []
        keys = list_keys(view, tool, bool(selection.names), pick, verbs, manager)
        h, w = stdscr.getmaxyx()
        head = [("  " + count_text(t, shown, units), "info"),
                ("  " + text(t, manager, f"view.{view}"), "info")]
        if not tool and not error:
            head.append(("  " + t("services_tui.no_package_tool"), "warn"))
        if selection.error:
            head.append(("  " + t("services_tui.selection_unread", path=str(S.SELECTION), reason=selection.error),
                         "warn"))
        if selection.kept:
            head.append(("  " + t("services_tui.selection_kept", count=len(selection.kept), path=str(S.SELECTION)),
                         "info"))
        if view == "mine" and not shown:
            head.append(("  " + t("services_tui.mine_empty"), "info"))
        if error:
            head = [("  " + text(t, manager, "unread", reason=error), "alert")]
        head = _fl._wrap(head, w) + [("", "body")]
        rows = list_rows(t, shown, by_name, w, selection.names)
        body = head + rows
        cursor = min(cursor, max(0, len(rows) - 1))
        from bob.tui import _chrome
        body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, keys, w))
        scroll = _fl._follow(len(head) + cursor, scroll, body_h) if rows else 0
        # The view shown, named in the title: seen at a glance (asked by the user).
        _fl._draw(stdscr, curses, t, title + "  ›  " + text(t, manager, f"view_name.{view}"), body, keys,
                  has_color, scroll, len(head) + cursor if rows else None, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, keys)
        from bob.tui import _help
        if _help.handled(act, stdscr, curses, t, has_color, "services"):
            continue
        if act == _keys.BACK:
            return ""
        if act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor = _fl._move(curses, act, ch, cursor, list(range(len(rows))), body_h)
        elif act == _keys.SVC_VIEW:
            # Where v leads: the view its label names (list_keys).
            name = shown[cursor].name if shown else ""
            view = next_view(view, tool, bool(selection.names))
            names = [u.name for u in S.visible(units, view, packages, selection.names)]
            cursor = names.index(name) if name in names else 0
        elif act == _keys.SVC_PICK and pick:
            selection, status = _picked(t, selection, shown[cursor].name)
        elif act == _keys.SELECT and shown:
            status = sheet(stdscr, curses, t, has_color, shown[cursor].name, by_name, run,
                           package=packages.get(shown[cursor].name) if tool else None, manager=manager)
            units, error = _read_again(S, run, packages, tool, manager)
            said_of.clear()
        elif _verb(act, verbs):
            # The row's service, acted on as from its sheet: the same page,
            # question, timer and journal (act_on).
            status = act_on(stdscr, curses, t, has_color, unit.name, _verb(act, verbs), d, words or [], run)
            units, error = _read_again(S, run, packages, tool, manager)
            said_of.clear()


def _read_again(S, run, packages: "dict[str, str]", tool: str, manager: str = "systemd"):
    """The list read again after a sheet or a command; the owners of the
    units new to it asked (*packages* updated in place)."""
    units, error = S.rc_listing(run) if manager == "openrc" else S.listing(run)
    missing = [u for u in units if u.name not in packages]
    if tool and missing and not error:
        more, _tool = S.rc_installed(missing, run) if manager == "openrc" else S.installed(missing, run)
        packages.update(more)
    return units, error


def _picked(t, selection, name: str):
    """*name* added to the selection or removed, written at once: the new
    selection and the status said (the old one kept when it cannot be written)."""
    from bob import service_control as S
    from bob.tui import _chrome
    new = S.toggled(selection, name)
    try:
        S.save_selection(new)
    except (OSError, ValueError) as exc:
        return selection, _chrome.refused(t("services_tui.pick_failed", path=str(S.SELECTION),
                                            reason=str(exc) or type(exc).__name__))
    key = "services_tui.picked" if name in new.names else "services_tui.unpicked"
    return new, _chrome.done(t(key, unit=name))


def _no_manager(stdscr, curses, t, has_color, title, which: str) -> None:
    """A service manager absent here: said, until Esc."""
    from bob.tui import _help
    from bob.tui import fixlog as _fl
    body = _fl._wrap([("  " + t(f"services_tui.manager.absent_{which}"), "warn")], stdscr.getmaxyx()[1])
    while True:
        _fl._draw(stdscr, curses, t, title, body, _NONE_KEYS, has_color, 0, None, "")
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _NONE_KEYS)
        if _help.handled(act, stdscr, curses, t, has_color, "services_menu"):
            continue
        if act == _keys.BACK:
            return


# ── a service ────────────────────────────────────────────────────────────────

#: Asked by the user (12 December 2026): "Enter on a service — a small
#: vertical menu with buttons that start, stop, restart… it, with witnesses
#: started/stopped/enabled… borrowed from systemd's screens". The state is
#: written as ``systemctl status`` writes it — its words, its colours (green
#: for what runs and what is enabled, the accent for disabled, red for failed
#: and masked) —, then one button a verb, in this order. A button that cannot
#: act stays, greyed, with why: nothing hidden.
BUTTONS = ("start", "stop", "restart", "reload", "enable", "disable")
_FILE_KIND = {"enabled": "ok", "enabled-runtime": "ok", "disabled": "warn", "masked": "alert",
              "masked-runtime": "alert"}
_ACTIVE_KIND = {"active": "ok", "reloading": "ok", "failed": "alert"}


def status_lines(t, unit: str, d: "dict[str, str]") -> "list[tuple[str, str]]":
    """The state as ``systemctl status`` heads it: its own words, untranslated
    (what a person compares with the command's output) — under OpenRC, as
    rc-service and rc-update say it."""
    active = d.get("ActiveState", "")
    if d.get("Manager") == "openrc":
        return [(f"  {glyph(_as_unit(d, unit))} {unit} - {d.get('Description', '') or '—'}",
                 _ACTIVE_KIND.get(active, "body")),
                (f"  {t('services_tui.openrc.field.script') + ':':<12} {d.get('FragmentPath', '')}", "body"),
                (f"  {t('services_tui.openrc.field.runlevels') + ':':<12} "
                 + (d.get("Runlevels") or t("services_tui.openrc.no_runlevel")), _FILE_KIND.get(d.get("UnitFileState", ""), "body")),
                (f"  {t('services_tui.openrc.field.status') + ':':<12} {d.get('SubState', '') or '—'}",
                 _ACTIVE_KIND.get(active, "body"))]
    loaded = d.get("LoadState", "") or "—"
    where = [d.get("FragmentPath", "")] if d.get("FragmentPath") else []
    if d.get("UnitFileState"):
        where.append(d["UnitFileState"])
    if d.get("UnitFilePreset"):
        where.append("preset: " + d["UnitFilePreset"])
    since = d.get("ActiveEnterTimestamp", "") if active in ("active", "reloading") else ""
    sub = f" ({d['SubState']})" if d.get("SubState") else ""
    lines = [(f"  {glyph(_as_unit(d, unit))} {unit} - {d.get('Description', '') or '—'}",
              _ACTIVE_KIND.get(active, "body")),
             (f"       Loaded: {loaded}" + (f" ({'; '.join(where)})" if where else ""),
              _FILE_KIND.get(d.get("UnitFileState", ""), "body")),
             (f"       Active: {active or 'inactive'}{sub}" + (f" since {since}" if since else ""),
              _ACTIVE_KIND.get(active, "body"))]
    if d.get("TriggeredBy"):
        lines.append((f"  TriggeredBy: {d['TriggeredBy']}", "body"))
    if d.get("MainPID", "0") not in ("", "0"):
        lines.append((f"     Main PID: {d['MainPID']}", "body"))
    return lines


def _as_unit(d: "dict[str, str]", unit: str):
    """*d* as a list row, for its glyph."""
    from bob import service_control as S
    return S.Unit(unit, active=d.get("ActiveState", ""))


def greyed(verb: str, d: "dict[str, str]", unit: str, verbs: "list[str]",
           words: "list[str] | None") -> str:
    """Why *verb*'s button cannot act ("" when it can): a key of
    ``services_tui.greyed``."""
    from bob import service_control as S
    if verb in verbs and words is not None:
        return ""
    if verb in verbs:
        return "no_privilege"
    if not d or unit.endswith("@.service") or d.get("LoadState") != "loaded":
        return "unavailable"
    running = d.get("ActiveState", "") in S._RUNNING
    state = d.get("UnitFileState", "")
    if verb == "start":
        return "running" if running else "refused"
    if verb in ("stop", "restart"):
        return "refused" if running else "stopped"
    if verb == "reload":
        return "no_reload" if running else "stopped"
    if verb == "enable" and state in ("enabled", "enabled-runtime"):
        return "enabled"
    if verb == "disable" and state == "disabled":
        return "disabled"
    return "boot_state"


def button_lines(t, d: "dict[str, str]", unit: str, verbs: "list[str]",
                 words: "list[str] | None") -> "list[tuple[str, str, str]]":
    """One row a button: (verb, text, kind) — a greyed one dim, with why."""
    width = max(len(t(f"services_tui.button.{v}")) for v in BUTTONS)
    out = []
    for verb in BUTTONS:
        why = greyed(verb, d, unit, verbs, words)
        label = f"    [ {t(f'services_tui.button.{verb}'):<{width}} ]  "
        if why:
            out.append((verb, label + t(f"services_tui.greyed.{why}", state=d.get("UnitFileState", "") or "—"),
                        "dim"))
        else:
            out.append((verb, label + _keys._glyph(_verb_action(verb)), "body"))
    return out


def sheet_lines(t, unit: str, d: "dict[str, str]", by_name, verbs: "list[str]",
                words: "list[str] | None", package: "str | None" = None) -> "list[tuple[str, str]]":
    """What systemd says of *unit* (as ``systemctl status``), what BOB knows
    of it, its buttons, what cannot be done and why."""
    head, buttons, foot = sheet_parts(t, unit, d, by_name, verbs, words, package)
    return head + [(text, kind) for _verb, text, kind in buttons] + foot


def sheet_parts(t, unit: str, d: "dict[str, str]", by_name, verbs: "list[str]",
                words: "list[str] | None", package: "str | None" = None):
    """The sheet in three: above the buttons, the buttons, below them."""
    from bob import service_control as S
    from bob.registry import shown_label
    if not d:
        manager = "systemd" if unit.endswith(".service") else "openrc"
        return [("  " + text(t, manager, "sheet_unread", unit=unit), "alert")], [], []

    def row(label: str, value: str, kind: str = "body") -> "tuple[str, str]":
        return (f"  {t('services_tui.field.' + label) + ':':<22} {value}", kind)

    lines = status_lines(t, unit, d) + [("", "body")]
    if package:
        lines.append(row("package", package))
    elif package == "":
        lines.append(row("package", t("services_tui.by_hand")))
    # OpenRC: a script has no other name (its own was shown "sshd.service" —
    # the alias rule of systemd's units, read on the real Alpine).
    other = [] if d.get("Manager") == "openrc" else sorted(S.names(d, unit) - {unit[: -len(".service")]})
    if other:
        lines.append(row("names", ", ".join(n + ".service" for n in other)))
    if d.get("TriggeredBy"):
        lines.append(("  " + t("services_tui.triggered_note", units=d["TriggeredBy"]), "info"))
    entry = S.known(unit, d, by_name)
    if entry is not None:
        lines.append(("  " + t("services_tui.known", label=shown_label(entry.label, t),
                               risk=t(f"services_tui.risk.{entry.risk}"),
                               ports=", ".join(entry.ports) or "—"), "info"))
    if S.security(unit):
        lines.append(("  " + t("services_tui.security"), "info"))
    lines.append(("", "body"))
    return lines, button_lines(t, d, unit, verbs, words), [("", "body")] + _cannot(t, unit, d, verbs, words)


def _cannot(t, unit: str, d: "dict[str, str]", verbs: "list[str]",
            words: "list[str] | None") -> "list[tuple[str, str]]":
    """What can be done, and what cannot, with why."""
    out = []
    state = d.get("UnitFileState", "")
    if unit.endswith("@.service"):
        out.append(("  " + t("services_tui.why.template"), "info"))
    elif state.startswith("masked") or d.get("LoadState") == "masked":
        out.append(("  " + t("services_tui.why.masked", unit=unit), "info"))
    elif d.get("LoadState") != "loaded":
        out.append(("  " + t("services_tui.why.not_loaded", load=d.get("LoadState", "") or "—"), "warn"))
    else:
        if state in ("static", "indirect", "generated", "transient", "alias", "enabled-runtime", ""):
            out.append(("  " + t("services_tui.why.boot", state=state or "—"), "info"))
        if d.get("RefuseManualStart") == "yes" or d.get("RefuseManualStop") == "yes":
            out.append(("  " + t("services_tui.why.refuse_manual"), "info"))
    if verbs and words is None:
        out.append(("  " + t("services_tui.why.no_privilege"), "warn"))
    elif verbs:
        how = t("services_tui.how_root") if not words else t("services_tui.how", tool=words[0])
        out.append(("  " + how, "info"))
    return out


def sheet(stdscr, curses, t, has_color, unit: str, by_name, run=None, package: "str | None" = None,
          manager: str = "systemd") -> str:
    """One service's sheet, until Esc; the status it leaves the list. ↑↓
    goes from one button that can act to the next, Enter presses it; Space,
    r, c and b stay their shortcuts."""
    from bob import service_control as S
    from bob.tui import _chrome, _help
    from bob.tui import fixlog as _fl
    title = "  bob --manage-services    " + unit
    status, scroll, chosen = "", 0, ""
    while True:
        d = S.details_of(manager, unit, run)
        words = prefix()
        verbs = S.offered(d, unit) if words is not None else []
        head, buttons, foot = sheet_parts(t, unit, d, by_name, S.offered(d, unit), words, package)
        w = stdscr.getmaxyx()[1]
        head = _fl._wrap(head, w)
        body = head + [(text, kind) for _verb, text, kind in buttons] + _fl._wrap(foot, w)
        live = [verb for verb, _text, kind in buttons if kind != "dim"]
        if chosen not in live:
            chosen = live[0] if live else ""
        at = len(head) + BUTTONS.index(chosen) if chosen else None
        keys = sheet_keys(verbs, pressable=bool(live))
        h = stdscr.getmaxyx()[0]
        body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, keys, w))
        if at is not None:
            scroll = _fl._follow(at, scroll, body_h)
        _fl._draw(stdscr, curses, t, title, body, keys, has_color, scroll, at, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, keys)
        if _help.handled(act, stdscr, curses, t, has_color, "service"):
            continue
        if act == _keys.BACK:
            return ""
        if act == _keys.MOVE and live:
            i = live.index(chosen) + _keys.direction(curses, ch)
            chosen = live[max(0, min(len(live) - 1, i))]
            continue
        if act == _keys.EDGE and live:
            chosen = live[0] if _keys.is_top(ch) else live[-1]
            continue
        if act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            scroll = _scrolled(curses, act, ch, scroll, len(body), h)
            continue
        verb = chosen if act is not None and _keys.base(act) == _keys.SELECT else _verb(act, verbs)
        if verb:
            status = act_on(stdscr, curses, t, has_color, unit, verb, d, words or [], run)


def _scrolled(curses, act, ch, scroll: int, length: int, h: int) -> int:
    from bob.tui import _chrome
    top = max(0, length - max(1, h - _chrome.BODY_TOP - 2))
    if act == _keys.MOVE:
        return max(0, min(top, scroll + _keys.direction(curses, ch)))
    if act == _keys.PAGE:
        return max(0, min(top, scroll + 10 * _keys.direction(curses, ch)))
    return 0 if _keys.is_top(ch) else top


def _verb(act, verbs: "list[str]") -> str:
    """The verb a key asks, among those offered."""
    if act is None:
        return ""
    base = _keys.base(act)
    if base == _keys.SVC_SWITCH:
        return "stop" if "stop" in verbs else ("start" if "start" in verbs else "")
    if base == _keys.SVC_BOOT:
        return "disable" if "disable" in verbs else ("enable" if "enable" in verbs else "")
    wanted = {_keys.SVC_RESTART: "restart", _keys.SVC_RELOAD: "reload"}.get(base, "")
    return wanted if wanted in verbs else ""


# ── a command ────────────────────────────────────────────────────────────────

def what_follows(t, unit: str, verb: str, d: "dict[str, str]", run=None) -> "list[tuple[str, str]]":
    """Before a command: what it does, and what may follow it (measured where
    BOB can: the unit's own stop command, the sessions a display manager
    opened)."""
    from bob import service_control as S
    k = S.kind(d, unit)
    lines = [("  " + t(f"services_tui.does.{verb}", unit=unit), "body")]
    manager = d.get("Manager", "systemd")
    if S.armed(k, verb):
        key = "openrc.follows_armed" if manager == "openrc" else "follows.armed"
        lines.append(("  " + t(f"services_tui.{key}", unit=unit, seconds=S.rollback_seconds()), "warn"))
    if S.warned(k, verb) and k == "early":
        lines.append(("  " + t(f"services_tui.follows_early.{verb}"), "warn"))
    elif S.warned(k, verb):
        lines.append(("  " + t(f"services_tui.follows.{k}_{verb}", unit=unit), "warn"))
        if k == "firewall" and verb == "stop" and S.exec_stop(d):
            lines.append(("  " + t("services_tui.follows.exec_stop", command=S.exec_stop(d)), "info"))
        if k == "display":
            count = S.display_sessions(S.names(d, unit), run)
            text = (t("services_tui.follows.sessions_unread") if count is None
                    else t("services_tui.follows.sessions", count=count))
            lines.append(("  " + text, "info"))
    # Only a stop: a disabled security service is not a gap the audit counts
    # (bob/checks/services_state.py — "intentionally disabled").
    if verb == "stop" and S.security(unit) and d.get("UnitFileState") in ("enabled", "enabled-runtime"):
        lines.append(("  " + t("services_tui.follows.security"), "info"))
    if verb == "stop" and d.get("TriggeredBy"):
        lines.append(("  " + t("services_tui.follows.triggered", units=d["TriggeredBy"]), "info"))
    return lines


def act_on(stdscr, curses, t, has_color, unit: str, verb: str, d: "dict[str, str]", words: "list[str]",
           run=None) -> str:
    """*verb* on *unit*: shown, confirmed, the team's perimeter asked, run
    through the person's sudo or doas (the timer first for a stop of ssh or
    the network), written to the journal; the status it leaves."""
    import shlex
    from bob import service_control as S
    from bob.tui import _chrome
    from bob.tui import fixlog as _fl
    k = S.kind(d, unit)
    command = S.command(verb, unit, d)
    guarded = S.armed(k, verb)
    seconds = S.rollback_seconds()
    arm = S.rc_arm_command if command.manager == "openrc" else S.arm_command

    def built() -> "list":
        return [arm(unit, seconds), command] if guarded else [command]
    if guarded or S.warned(k, verb):
        w = stdscr.getmaxyx()[1]
        body = _fl._wrap(what_follows(t, unit, verb, d, run), w) + [("", "body")]
        body += _fl._wrap([("    " + shlex.join(words + step.argv()), "verbatim") for step in built()], w)
        title = "  bob --manage-services    " + unit + "  ›  " + t(f"services_tui.verb.{verb}")
        if _fl._read(stdscr, curses, t, title, body, _COMMAND_KEYS, has_color, topic="service") != _keys.RUN:
            return _chrome.info(t("team_wizard.cancelled"))
    said: "list[str]" = []
    try:
        if not S.asked(verb, unit, t=t, ask=lambda q: _chrome.ask_confirm(stdscr, curses, t, q), say=said.append):
            return _chrome.refused(" ".join(s.strip() for s in said) or t("team_wizard.cancelled"))
    except (OSError, ValueError) as exc:
        said.append(t("services_tui.not_asked", reason=str(exc) or type(exc).__name__))
    # The timer's deadline is a point on systemd's clock, fixed when its
    # command is written: written at the question, run as asked — and asked
    # again, written anew, when the answer came too late for the delay said.
    again = ""
    while True:
        steps, at, wall = built(), _clock(), time.time()
        question = again + t("services_tui.confirm",
                             command=" && ".join(shlex.join(words + step.argv()) for step in steps))
        if not _chrome.ask_confirm(stdscr, curses, t, question):
            return _chrome.info(t("team_wizard.cancelled"))
        if not guarded or _clock() - at <= _LATE:
            break
        again = t("services_tui.confirm_again") + " "
    before = d
    results = []
    for step in steps:
        code, last = _run_step(stdscr, words + step.argv())
        _journal(t, step, code, said)
        results.append((step, code, last))
        if code != 0:
            break
    return _after(stdscr, curses, t, has_color, unit, command, steps, results, before, words, said, run,
                  wall + seconds)


def _unique(said: "list[str]") -> "list[str]":
    """What the code said, each line once, in order."""
    out: "list[str]" = []
    for line in said:
        if line.strip() and line.strip() not in out:
            out.append(line.strip())
    return out


def _run_step(stdscr, argv: "list[str]") -> "tuple[int, str]":
    """One command: on BOB's screen when nothing will be asked, on the
    terminal otherwise (bob/tui/switch.py's run_command)."""
    from bob.tui import switch
    return switch.run_command(stdscr, argv)


def _journal(t, step, code: int, said: "list[str]") -> None:
    """The command written to the admin journal by root (said when it could not be)."""
    from bob import service_control as S
    try:
        S.ran(step.argv(), code, t=t, say=said.append)
    except (OSError, ValueError) as exc:
        said.append(t("services_tui.not_recorded", reason=str(exc) or type(exc).__name__))


def _after(stdscr, curses, t, has_color, unit, command, steps, results, before, words, said, run,
           deadline: float = 0.0) -> str:
    """What the commands did, read again: the status — or, after a stop
    with the timer armed, the keep-or-start-again screen."""
    from bob import service_control as S
    from bob.tui import _chrome
    extra = _unique(said)
    last_step, code, last = results[-1]
    m = command.manager
    if code != 0:
        said = text(t, m, "arm_failed", unit=unit, code=code, last=last or "—") if last_step.verb == "arm" \
            else t("services_tui.failed", unit=unit, code=code, last=last or "—")
        if len(results) == 2 and results[0][0].verb == "arm":
            # v0.52.0 — the stop failed after the timer or net was armed: it
            # stays armed and starts the service at its deadline (a start of
            # a running service changes nothing). Said, not left to surprise.
            at = time.strftime("%H:%M:%S", time.localtime(deadline or time.time() + S.rollback_seconds()))
            said += " — " + text(t, m, "left_armed", unit=unit, deadline=at)
        return _chrome.refused(" — ".join([said] + extra))
    got = S.effect(command, S.details_of(m, unit, run), before)
    done = text(t, m, f"effect.{got}", unit=unit, verb=t(f"services_tui.verb.{command.verb}"))
    if len(steps) == 2 and got == "done":
        return keep_screen(stdscr, curses, t, has_color, unit, steps[0], words, done, run, deadline)
    line = " — ".join([done] + extra)
    return _chrome.done(line) if got != "not_done" else _chrome.refused(line)


def keep_screen(stdscr, curses, t, has_color, unit: str, arm, words: "list[str]", done: str, run=None,
                deadline: float = 0.0) -> str:
    """After a stop of ssh or the network: y keeps it (the timer stopped), n
    starts the service again now, Esc leaves the timer to do it."""
    from bob import service_control as S
    from bob.tui import _chrome, _help
    from bob.tui import fixlog as _fl
    # The deadline the timer's command was written with (when the question was asked).
    deadline = time.strftime("%H:%M:%S", time.localtime(deadline or time.time() + S.rollback_seconds()))
    m = arm.manager
    how = text(t, m, "keep_how", timer=arm.timer() + ".timer", pid=S.undo_pid(arm.token) if m == "openrc" else "")
    body = _fl._wrap([("  " + done, "ok"), ("", "body"),
                      ("  " + text(t, m, "keep_ask", unit=unit, deadline=deadline), "warn"),
                      ("", "body"), ("  " + how, "info")],
                     stdscr.getmaxyx()[1])
    title = "  bob --manage-services    " + unit + "  ›  " + t("services_tui.keep_title")
    while True:
        _fl._draw(stdscr, curses, t, title, body, _KEEP_KEYS, has_color, 0, None, "")
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _KEEP_KEYS)
        if _help.handled(act, stdscr, curses, t, has_color, "service_keep"):
            continue
        if act == _keys.BACK:
            return _chrome.info(text(t, m, "left_armed", unit=unit, deadline=deadline))
        if act not in (_keys.CONFIRM, _keys.ROLLBACK_NOW):
            continue
        said: "list[str]" = []
        # OpenRC: the net's group, once checked to be still the net's (None: gone).
        keep = S.keep_command(arm)
        if keep is None:
            return _chrome.info(t("services_tui.openrc.keep_gone", unit=unit))
        steps = [keep]
        if act == _keys.ROLLBACK_NOW:
            steps.insert(0, S.Command("start", unit, manager=m))
        for step in steps:
            code, last = _run_step(stdscr, words + step.argv())
            _journal(t, step, code, said)
            if code != 0:
                return _chrome.refused(" — ".join([t("services_tui.failed", unit=unit, code=code, last=last or "—")]
                                                  + _unique(said)))
        key = "kept" if act == _keys.CONFIRM else "started_again"
        return _chrome.done(" — ".join([text(t, m, key, unit=unit)] + _unique(said)))


def text_report(t, run=None) -> "list[str]":
    """Without a terminal: the default list, one service a line."""
    from bob import service_control as S
    which = S.manager()
    if not which:
        return [t("services_tui.manager.none")]
    units, error, packages, tool = _read(S, which, run)
    if error:
        return [text(t, which, "unread", reason=error)]
    selection = S.load_selection()
    view = "mine" if selection.names else ("installed" if tool else "services")
    shown = S.visible(units, view, packages, selection.names)
    lines = [count_text(t, shown, units), text(t, which, f"view.{view}")]
    if not tool:
        lines.append(t("services_tui.no_package_tool"))
    if selection.error:
        lines.append(t("services_tui.selection_unread", path=str(S.SELECTION), reason=selection.error))
    lines += [line.rstrip() for line, _kind in list_rows(t, shown, S.catalogue(), 120, selection.names)]
    lines.append(t("services_tui.text_how"))
    return lines
