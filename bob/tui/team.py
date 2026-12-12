"""v0.43.0 (B-045) — ``bob --manage-team``: the team on a full screen.

Asked by the user (22 November 2026, evening): a real wizard, like
``--manage-logs`` — not a list of choices in the terminal the audit writes to.
Two choices on the landing screen: the team (master, members and their
attributes) and what is recorded (``--journals``); the journals themselves
are read in ``--manage-logs``.

Every change goes through the very code of the commands (``team.command``,
``journals.set_categories``): the same checks, the same traces, and the same
question outside a declared perimeter — asked here on the screen's context
row, what it has to say kept for the status line. Without a terminal,
``--manage-team`` falls back to the numbered menu (bob/team_wizard.py).

Like every module under bob/tui, this one never imports curses at top level.
"""

from __future__ import annotations

from bob import _names
from bob._privilege import with_privilege
from bob.tui import _keys

#: The landing screen: five choices (v0.46.0: the team's group); q exits, l switches language.
_HOME_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.pick(4), _keys.HELP) + _keys.LANDING_EXIT
#: v0.45.0 (B-045, B-049) — the masters and their mail: Enter changes the row
#: under the cursor (your address, when, the summary's time), n names a
#: master, d removes the one under the cursor, t hands your role over.
_MASTERS_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.labelled(_keys.NEW, "master"),
                                    _keys.labelled(_keys.DELETE, "master"), _keys.HANDOVER,
                                    _keys.TEST_MAIL, _keys.HELP) + _keys.NESTED_EXIT
#: v0.45.0 (B-045, asked by the user, 29 November 2026) — a master's address
#: chosen in their address book, the one of --manage-cron: Enter chooses, n adds.
_ADDRESS_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.labelled(_keys.NEW, "address"), _keys.TEST_MAIL, _keys.HELP) \
    + _keys.NESTED_EXIT
#: The team, like the report list of --manage-logs (the convention of every
#: list, asked by the user): Enter opens a member, Space marks one, a marks
#: all, d removes (the marked ones, else a selection — 2, 1,3, 2-4, all), n
#: adds an account. Once something is marked: Space, d, u (unmark).
#: v0.49.0 (B-072) — c: the team's group under another name.
#: v0.50.0 (B-064) — +: an account that does not exist yet.
_TEAM_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.TOGGLE, _keys.ALL, _keys.labelled(_keys.DELETE, "member"),
                                 _keys.labelled(_keys.NEW, "member"), _keys.NEW_ACCOUNT, _keys.RENAME_GROUP,
                                 _keys.HELP) + _keys.NESTED_EXIT
_TEAM_MARKED_KEYS = _keys.NAVIGATION + (_keys.TOGGLE, _keys.labelled(_keys.DELETE, "marked_members"), _keys.UNMARK,
                                        _keys.HELP) + _keys.NESTED_EXIT
#: Adding accounts: Space marks, a marks all, Enter takes the marked ones (else
#: the current one); once something is marked, u unmarks.
_PICK_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.TOGGLE, _keys.ALL, _keys.HELP) + _keys.NESTED_EXIT
_PICK_MARKED_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.TOGGLE, _keys.UNMARK, _keys.HELP) + _keys.NESTED_EXIT
#: No team yet: Enter on "create the team".
_NOTEAM_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.HELP) + _keys.NESTED_EXIT
#: A list of boxes (a member's attributes, what is recorded): Space ticks, Enter applies.
_CHECK_KEYS = _keys.NAVIGATION + (_keys.TOGGLE, _keys.SUBMIT, _keys.HELP) + _keys.NESTED_EXIT

#: v0.46.0 (B-060) — the group's commands before they run: read (scrolled),
#: then x asks to run them.
#: v0.50.0 (asked by the user, 11 December 2026) — one, several or all of
#: them, as every list: Space marks, a marks all, u unmarks; x runs the
#: marked ones, else asks which (2, 1,3, 2-4, all).
_RUN_KEYS = _keys.NAVIGATION + (_keys.TOGGLE, _keys.ALL, _keys.RUN, _keys.HELP) + _keys.NESTED_EXIT
_RUN_MARKED_KEYS = _keys.NAVIGATION + (_keys.TOGGLE, _keys.UNMARK, _keys.RUN, _keys.HELP) + _keys.NESTED_EXIT
#: v0.46.0 (B-060) — off in the test suite (tests/conftest.py): whether sudo
#: or doas is on the machine running it must not change the screens a test sees.
OFFER_RUN = True

_TEAM_ICON = "\U0001f465"
_RECORD_ICON = "⚙"
_NOTEPAD_ICON = "\U0001f4d3"
_MAIL_ICON = "✉"
_GROUP_ICON = "⚑"


class _Context:
    """The question and the messages of the team code, kept on the screen."""

    def __init__(self, stdscr, curses, t):
        from bob.tui import _chrome
        self.said: "list[str]" = []
        self.ask = lambda q: _chrome.ask_confirm(stdscr, curses, t, q)
        self.say = self.said.append

    def status(self, lines: "list[str]", fallback: str) -> str:
        """The status line: what was done, then anything the code had to say."""
        from bob.tui import _chrome
        extra = [m.strip(" ⚠") for m in self.said if m.strip()]
        if lines:
            return _chrome.done(" — ".join([" ".join(lines)] + extra))
        return _chrome.info(" — ".join([fallback] + extra))


def _command(stdscr, curses, t, args: "list[str]") -> str:
    """One ``--team`` command; the status line it leaves."""
    from bob import team
    from bob.tui import _chrome
    ctx = _Context(stdscr, curses, t)
    try:
        lines = team.command(args, t, ask=ctx.ask, say=ctx.say)
    except team.TeamError as exc:
        return _chrome.refused(_team_err(t, exc))
    except OSError as exc:
        # v0.51.0 — a refusal of root's side under sudo (CollectionFailed, an
        # OSError) said on the status line: it stopped the screen with "Fatal
        # error" (seen by the user, 12 December 2026).
        return _chrome.refused(exc.strerror or str(exc))
    return ctx.status(lines, t("team_wizard.cancelled"))


def _team_err(t, exc) -> str:
    """A refusal of the team code; for want of root, how to get it (r)."""
    return t(f"team.err.{exc.key}", **exc.vars) + (_keys.root_hint(t) if exc.key == "needs_root" else "")


def _input(stdscr, t, prompt: str) -> "str | None":
    from bob import manage_logs as ml
    return ml._context_input(stdscr, t, None, prompt)


# ---------------------------------------------------------------------------
# Screens
# ---------------------------------------------------------------------------

def _home_rows(t) -> "list[tuple[str, str]]":
    from bob import journals as J
    from bob import team
    try:
        decl = team.load()
    except team.TeamError as exc:
        decl, kind = None, "warn"
        first = t(f"team.err.{exc.key}", **exc.vars)
    else:
        kind = "body"
        first = (t("team_tui.home_team", master=decl.master, count=len(decl.members)) if decl
                 else t("team_tui.home_no_team"))
    off = J.load_settings().off
    recorded = t("team_tui.home_recorded", on=len(J.CATEGORIES) - len(off), total=len(J.CATEGORIES))
    # v0.43.0 (user, 23 November 2026) — the journals live in --manage-logs
    # only: a second door here was a duplicate.
    # v0.45.0 (B-052) — the notepads, third.
    # v0.45.0 (B-045, B-049) — the masters and their mail, fourth.
    masters = (t("team_tui.home_masters", masters=", ".join(team.masters(decl)),
                 when=t(f"team.mail_when.{team.mail_when(decl)}")) if decl else t("team_tui.home_masters_none"))
    # v0.49.0 (B-072, asked by the user, 5 December 2026) — the team's group
    # is no longer a fifth choice: shown and renamed (c) on the team's screen.
    return [(f"1  {_TEAM_ICON} {first}", kind), (f"2  {_RECORD_ICON} {recorded}", "body"),
            (f"3  {_NOTEPAD_ICON} {t('team_tui.home_notepads')}", "body"),
            (f"4  {_MAIL_ICON} {masters}", "body")]


def _home(stdscr, curses, t, config, has_color, status: str = "", cursor: int = 0) -> str:
    """The landing screen; *cursor* is the choice just left (v0.43.0: coming
    back, the selection stays on it — CONVENTIONS.md)."""
    from bob.tui import fixlog as _fl
    title = "  bob --manage-team    " + t("team_wizard.title")
    while True:
        body = [("  " + text, kind) for text, kind in _home_rows(t)]
        _fl._draw(stdscr, curses, t, title, body, _HOME_KEYS, has_color, 0, cursor, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _HOME_KEYS)
        from bob.tui import _help
        if _help.handled(act, stdscr, curses, t, has_color, 'team_home'):
            continue
        if act == _keys.QUIT:
            return "quit"
        if act == _keys.LANG:
            _keys.toggle_language(config)
        elif act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor = _fl._move(curses, act, ch, cursor, [0, 1, 2, 3], 4)
        elif act == _keys.SELECT or (act and act.startswith("pick:")):
            choice = cursor if act == _keys.SELECT else ch - ord("1")
            return _CHOICES[choice]


def _checks(stdscr, curses, t, has_color, title: str, items: "list[tuple[str, str]]",
            load, apply, status: str = "", all_label: "str | None" = None,
            topic: str = "member") -> None:
    """A list of boxes: Space ticks, Enter applies — and the screen stays, the
    boxes read again from what is now declared, the outcome on the status line
    (asked by the user: only the keys the banner offers act; nothing leaves the
    screen but Esc). *load* gives the ticked set, *apply* applies one and
    returns the status line. *all_label*: a first row that ticks every box —
    or unticks them all when all are ticked (v0.43.0, asked by the user)."""
    from bob.tui import _chrome
    from bob.tui import fixlog as _fl
    ticked = set(load())
    keys = [key for key, _label in items]
    top = 1 if all_label else 0
    cursor = 0
    rows = list(range(0, len(items) + top))
    while True:
        h, w = stdscr.getmaxyx()
        body = []
        # v0.49.0 (B-074) — a ticked box: ✔ and the colour of what turns on.
        if all_label:
            every = set(keys) <= ticked
            body.append((f"  [{'✔' if every else ' '}] {all_label}", "on" if every else "body"))
        body += [(f"  [{'✔' if key in ticked else ' '}] {label}", "on" if key in ticked else "body")
                 for key, label in items]
        body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, _CHECK_KEYS, w))
        _fl._draw(stdscr, curses, t, title, body, _CHECK_KEYS, has_color,
                  _fl._follow(cursor, 0, body_h), cursor, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _CHECK_KEYS)
        from bob.tui import _help
        if _help.handled(act, stdscr, curses, t, has_color, topic):
            continue
        if act == _keys.BACK:
            return
        if act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor = _fl._move(curses, act, ch, cursor, rows, body_h)
        elif act == _keys.TOGGLE:
            if all_label and cursor == 0:
                ticked = set() if set(keys) <= ticked else set(keys)
            else:
                key = items[cursor - top][0]
                ticked.symmetric_difference_update({key})
        elif act == _keys.SUBMIT:
            status = apply(set(ticked))
            ticked = set(load())


def _attr_label(t, attr: str) -> str:
    """*attr* padded to the longest attribute (v0.50.0: a fixed 22), then
    what it allows."""
    from bob import team
    from bob.domain_scores import LABELS
    width = max(len(a) for a in team.ATTRIBUTES)
    if attr.startswith("fix:") and attr != "fix:*":
        return f"{attr:<{width}}  {t('team_tui.attr.fix', domain=LABELS.get(attr[4:], attr[4:]))}"
    if attr.startswith("edit:"):
        return f"{attr:<{width}}  {t('team_tui.attr.edit', tool=t('config_files.tool.' + attr[5:]))}"
    key = {"fix:*": "fix_all", "note-autres": "note_autres"}.get(attr, attr)
    return f"{attr:<{width}}  {t(f'team_tui.attr.{key}')}"


def _member(stdscr, curses, t, has_color, accounts: "str | list[str]") -> str:
    """The attributes of one account — or of several, picked together: Enter
    applies through --team grant/revoke and the screen stays (Esc goes back).
    For several, the boxes start from what they all hold; an attribute is
    revoked only when its box was ticked and is unticked — one held by some
    of them only is never taken away unasked."""
    from bob import team
    from bob.tui import _chrome
    names = [accounts] if isinstance(accounts, str) else list(accounts)

    def held(account):
        decl = team.load()
        return set(decl.members.get(account, [])) if decl else set()

    def load():
        sets = [held(a) for a in names]
        return set.intersection(*sets) if sets else set()

    def apply(chosen):
        common = load()
        status = []
        for account in names:
            current = held(account)
            grant = [a for a in team.ATTRIBUTES if a in chosen - current]
            revoke = [a for a in team.ATTRIBUTES if a in (common - chosen) & current]
            if grant:
                status.append(_command(stdscr, curses, t, ["grant", account, ",".join(grant)]))
            if revoke:
                status.append(_command(stdscr, curses, t, ["revoke", account, ",".join(revoke)]))
        if not status:
            return _chrome.info(t("team_wizard.cancelled"))
        return " — ".join(status)

    items = [(a, _attr_label(t, a)) for a in team.ATTRIBUTES]
    title = "  bob --manage-team    " + t("team_tui.member_title", account=", ".join(names))
    _checks(stdscr, curses, t, has_color, title, items, load, apply,
            all_label=t("team_tui.all_attributes"))
    return ""


def _pick_accounts(stdscr, curses, t, has_color, decl, members_too: bool = False) -> "list[str]":
    """The host's login accounts not yet declared: Space marks one, a marks
    them all, u unmarks; Enter takes the marked ones (else the current one).
    The last row lets one type another name (a system account, say).
    *members_too* (v0.45.0, naming a master): the members first."""
    from bob import team
    from bob.tui import _chrome
    from bob.tui import fixlog as _fl
    names = (sorted(decl.members) if members_too else []) + team.candidate_accounts(decl)
    lo, hi = team.uid_range()
    head = t("team_tui.pick_head", low=lo, high=hi) if names else with_privilege(t("team_tui.no_candidates", low=lo, high=hi))
    if not names and not members_too and _can_create():
        head = t("account_new.no_candidates", low=lo, high=hi)      # v0.50.0 (B-064) — ➕ below makes one
    if members_too:
        head = t("team_tui.pick_master_head", low=lo, high=hi)
    rows = list(range(2, 2 + len(names) + (1 if members_too else 2)))
    cursor = rows[0]
    marked: "set[str]" = set()
    said = ""
    title = "  bob --manage-team    " + t("team_tui.pick_master_title" if members_too else "team_tui.pick_title")
    while True:
        h, w = stdscr.getmaxyx()
        keys = _PICK_MARKED_KEYS if marked else _PICK_KEYS
        body = [("  " + head, "body"), ("", "body")]
        # v0.49.0 (B-074) — a marked row: ✔ and the marks' colour.
        body += [(f"{' ✔' if n in marked else '  '}{i:>2}  {_names.mark(n)}", "marked" if n in marked else "body")
                 for i, n in enumerate(names, 1)]
        body += [("  " + t("team_tui.other_account"), "ok")]
        if not members_too:
            # v0.50.0 (B-064, decided with the user, 11 December 2026).
            body += [("  ➕ " + t("account_new.pick_row"), "ok")]
        body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, keys, w))
        _fl._draw(stdscr, curses, t, title, body, keys, has_color, 0, cursor, said)
        said = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, keys)
        from bob.tui import _help
        if _help.handled(act, stdscr, curses, t, has_color, 'pick_accounts'):
            continue
        i = rows.index(cursor)
        if act == _keys.BACK:
            return []
        if act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor = _fl._move(curses, act, ch, cursor, rows, body_h)
        elif act == _keys.TOGGLE and i < len(names):
            marked.symmetric_difference_update({names[i]})
        elif act == _keys.ALL:
            marked = set(names)
        elif act == _keys.UNMARK:
            marked.clear()
        elif act == _keys.SELECT:
            if marked:
                return [n for n in names if n in marked]
            if i < len(names):
                return [names[i]]
            if i > len(names):                   # ➕ an account that does not exist yet
                status, made = _new_account(stdscr, curses, t, has_color)
                if made:
                    return [made]
                said = status                    # shown on the list, which stays
                continue
            typed = _input(stdscr, t, t("team_tui.account_prompt"))
            if not typed or not typed.strip():
                return []
            name = typed.strip()
            # v0.50.0 (B-064) — a name no account has, where one can be made:
            # offered (declined, nothing is done); elsewhere the refusal of
            # --team grant says the command that makes it, as before.
            if not members_too and _can_create() and not _account_exists(name):
                if not _chrome.ask_confirm(stdscr, curses, t, t("account_new.offer", name=name)):
                    return []
                status, made = _new_account(stdscr, curses, t, has_color, name)
                return [made] if made else []
            return [name]


def _can_create() -> bool:
    """Whether an account can be made from here: root, or a sudo or doas to
    ask it through (the screens' own test, OFFER_RUN)."""
    from bob import team
    return OFFER_RUN and team.run_prefix() is not None


def _account_exists(name: str) -> bool:
    from bob import account_create as AC
    return AC._account_exists(name)


def _new_account(stdscr, curses, t, has_color, name: "str | None" = None) -> "tuple[str, str | None]":
    """v0.50.0 (B-064) — the creation's screens (bob/tui/account_new.py)."""
    from bob.tui import account_new
    return account_new.create(stdscr, curses, t, has_color, name)


def _remove(stdscr, curses, t, chosen: "list[str]") -> str:
    """Remove *chosen* after one confirmation naming them."""
    from bob.tui import _chrome
    if not _chrome.ask_confirm(stdscr, curses, t, t("team_tui.confirm_remove_many", accounts=", ".join(chosen))):
        return _chrome.info(t("team_wizard.cancelled"))
    return " — ".join(_command(stdscr, curses, t, ["remove", a]) for a in chosen)


def _held(t, decl, account: str) -> str:
    """A member's attributes as the list shows them: every one of them said
    "all attributes" (v0.51.0, asked by the user, 12 December 2026: the
    eighteen names in a row read as nothing); some, named; none, said."""
    from bob import team
    held = team.perimeter(decl, account)
    if held == list(team.ATTRIBUTES):
        return t("team_tui.all_attributes")
    return ", ".join(held) or t("team.no_attributes")


#: v0.51.0 — the row of every member, above the first one (not an account).
_ALL = object()
_ALL_ICON = "\U0001f465"


def _team(stdscr, curses, t, has_color) -> None:
    from bob import team
    from bob.selection import SelectionError, parse_selection
    from bob.tui import _chrome
    from bob.tui import fixlog as _fl
    cursor, status = None, ""
    anchor: "str | None" = None
    marked: "set[str]" = set()
    title = "  bob --manage-team    " + t("team_tui.team_title")
    scroll = 0
    while True:
        h, w = stdscr.getmaxyx()
        try:
            decl = team.load()
        except team.TeamError as exc:
            decl, status = None, _chrome.refused(_team_err(t, exc))
        if decl is None:
            body = [("  " + t("team_tui.no_team"), "body"), ("", "body"),
                    ("  " + t("team_wizard.opt.init"), "ok")]
            _fl._draw(stdscr, curses, t, title, body, _NOTEAM_KEYS, has_color, 0, 2, status)
            status = ""
            ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
            act = _keys.resolve(curses, ch, _NOTEAM_KEYS)
            from bob.tui import _help
            if _help.handled(act, stdscr, curses, t, has_color, 'no_team'):
                continue
            if act == _keys.BACK:
                return
            if act == _keys.SELECT and _chrome.ask_confirm(stdscr, curses, t, t("team_tui.confirm_init")):
                # v0.49.0 (B-072, decided with the user, 5 December 2026) — the
                # group's name asked at once (Enter: bob); Esc creates nothing.
                typed = _input(stdscr, t, t("team_tui.init_group_prompt", group=team.GROUP))
                if typed is None:
                    status = _chrome.info(t("team_wizard.cancelled"))
                    continue
                status = _command(stdscr, curses, t, ["init"])
                chosen = typed.strip()
                if chosen and chosen != team.GROUP and _loaded() is not None:
                    status = _group(stdscr, curses, t, has_color, chosen) or status
            continue
        members = sorted(decl.members)
        marked &= set(members)
        keys = _TEAM_MARKED_KEYS if marked else _TEAM_KEYS
        masters = team.masters(decl)
        # v0.45.0 (B-055 step 3) — the declaration against the group bob, the
        # commands said, never run; after the rows — before them when the
        # group is an account's own (v0.45.1, B-061: a warning no length of
        # the list may push off the screen).
        gap = team.group_gap(decl)
        # v0.46.0 (B-060) — x runs the commands said below, where they can run.
        runnable, prefix = _runnable(team.group_commands(decl, gap))
        if runnable:
            keys = _with_run(keys)
        said: "list[tuple[str, str]]" = []
        for ln in team.group_lines(decl, t, gap):
            if ln.startswith("    "):
                said.append(("  " + ln, "verbatim"))
                continue
            # v0.45.1 (B-061) — seen on the real Mint's screen: cut at its
            # edge, the warning lost what not to do. Wrapped; commands whole.
            kind = "ok" if ln == t("team.group.ok", group=team.group_name(decl)) else "warn"
            said += _fl._wrap([("  " + ln, kind)], w)
        body = said + [("", "body")] if gap.get("personal") else []
        # v0.49.0 (B-072) — the team's group, above the masters; c renames it.
        body += [(f"  {_GROUP_ICON} " + t("team_tui.team_group_row", group=_names.strong(team.group_name(decl))), "info"),
                 ("", "body")]
        # v0.50.0 — the names padded to the longest shown, masters and
        # members alike (16 and 18 before: a longer name pushed the rest).
        width = max([len(m) for m in list(masters) + list(members)] + [16])
        body += [(f"  ★ {_names.cell(m, width)}   {t('team_tui.master_all')}", "ok") for m in masters] \
            + [("", "body")]
        first = len(body)                        # where the members' rows start
        # v0.51.0 (asked by the user, 12 December 2026: "une ligne placée avant
        # le premier utilisateur appelée tous les utilisateurs, pour pouvoir
        # attribuer les mêmes attributs à tout le monde en un seul coup") —
        # Enter on it: the attributes of every member at once (_member).
        who: list = ([_ALL] if members else []) + members
        if members:
            every = set(members) <= marked
            body.append((f"{' ✔' if every else '  '}{_ALL_ICON}  " + t("team_tui.all_members", count=len(members)),
                         "marked" if every else "info"))
        # Numbered, a mark before the number: the convention of every list.
        # v0.49.0 (B-074) — a marked row: ✔ and the marks' colour.
        body += [(f"{' ✔' if m in marked else '  '}{i:>2}  {_names.cell(m, width)}  {_held(t, decl, m)}",
                  "marked" if m in marked else "body")
                 for i, m in enumerate(members, 1)]
        if not members:
            body.append(("  " + t("team_wizard.no_members"), "body"))
        if not gap.get("personal"):
            body += [("", "body")] + said
        rows = list(range(first, first + len(who)))
        # v0.43.0 — the selection stays on the member just left (by name, the
        # list may have changed); a member removed leaves it at the same rank.
        # v0.51.0 — the first member first, the row of all just above it.
        if anchor in who:
            cursor = rows[who.index(anchor)]
        elif rows:
            start = rows[1] if members else rows[0]
            cursor = min(cursor if cursor in rows or (cursor or 0) > rows[-1] else start, rows[-1])
        else:
            cursor = None
        body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, keys, w))
        # v0.45.1 — the list follows the selection: on a screen shorter than
        # the team, a member could be selected, and acted on, unseen. From the
        # first member the top is shown; from the last, what is under the list.
        if cursor is None or (cursor == rows[0] and cursor < body_h):
            scroll = 0
        else:
            scroll = _fl._follow(cursor, scroll, body_h)
            if cursor == rows[-1]:
                scroll = max(scroll, min(cursor, len(body) - body_h))
        _fl._draw(stdscr, curses, t, title, body, keys, has_color, scroll, cursor, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, keys)
        from bob.tui import _help
        if _help.handled(act, stdscr, curses, t, has_color, 'team'):
            continue
        current = who[rows.index(cursor)] if cursor is not None else None
        if act == _keys.BACK:
            return
        if act in (_keys.MOVE, _keys.PAGE, _keys.EDGE) and cursor is not None:
            cursor = _fl._move(curses, act, ch, cursor, rows, body_h)
            anchor = who[rows.index(cursor)]
        elif act == _keys.TOGGLE and current is _ALL:
            marked = set() if set(members) <= marked else set(members)
        elif act == _keys.TOGGLE and current:
            marked.symmetric_difference_update({current})
        elif act == _keys.ALL:
            marked = set(members)
        elif act == _keys.UNMARK:
            marked.clear()
        elif act == _keys.SELECT and current is _ALL:
            anchor = current
            status = _member(stdscr, curses, t, has_color, list(members))
        elif act == _keys.SELECT and current:
            anchor = current
            status = _member(stdscr, curses, t, has_color, current)
        elif act == _keys.NEW:
            picked = _pick_accounts(stdscr, curses, t, has_color, decl)
            if picked:
                anchor = picked[0]
                status = _member(stdscr, curses, t, has_color, picked)
        elif act == _keys.NEW_ACCOUNT:
            # v0.50.0 (B-064) — the account made, then (decided with the
            # user, 10 December 2026) offered to the team.
            status, made = _new_account(stdscr, curses, t, has_color)
            if made and _chrome.ask_confirm(stdscr, curses, t, t("account_new.add_to_team", name=made)):
                anchor = made
                status = _member(stdscr, curses, t, has_color, [made]) or status
        elif act == _keys.RUN and runnable:
            status = _run_group(stdscr, curses, t, has_color, runnable, prefix)
        elif act == _keys.RENAME_GROUP:
            status = _group(stdscr, curses, t, has_color)
        elif act == _keys.DELETE and members:
            if marked:
                status = _remove(stdscr, curses, t, sorted(marked))
                marked.clear()
                continue
            from bob import manage_logs as ml
            raw = ml._context_input(stdscr, t, None, t("team_tui.remove_prompt"))
            if not raw or not raw.strip():
                continue
            try:
                chosen = [members[n - 1] for n in parse_selection(raw, range(1, len(members) + 1))]
            except SelectionError as exc:
                status = _chrome.refused(t("selection." + exc.kind, **exc.vars))
                continue
            status = _remove(stdscr, curses, t, chosen)

def _recorded(stdscr, curses, t, has_color) -> str:
    """What is recorded; Enter applies through --journals on/off and the
    screen stays (Esc goes back)."""
    from bob import journals as J
    from bob import team
    from bob.tui import _chrome

    def load():
        return set(J.CATEGORIES) - J.load_settings().off

    def apply(chosen):
        off = J.load_settings().off
        turn_on = sorted(c for c in chosen if c in off)
        turn_off = sorted(c for c in J.CATEGORIES if c not in chosen and c not in off)
        if not turn_on and not turn_off:
            return _chrome.info(t("team_wizard.cancelled"))
        ctx = _Context(stdscr, curses, t)
        lines: "list[str]" = []
        try:
            for cats, on in ((turn_on, True), (turn_off, False)):
                if cats:
                    lines += J.set_categories(cats, on, t, ask=ctx.ask, say=ctx.say)
        except team.TeamError as exc:
            return _chrome.refused(_team_err(t, exc))
        return ctx.status(lines, t("team_wizard.cancelled"))

    from bob import _columns
    # v0.50.0 — in columns: the category, what it records, its journal.
    laid = _columns.table([[c, t(f"team_tui.category.{c}"), "→ " + str(J.path(J.CATEGORIES[c]))]
                           for c in J.CATEGORIES])
    items = list(zip(J.CATEGORIES, laid, strict=True))
    title = "  bob --manage-team    " + t("team_wizard.opt.journals")
    _checks(stdscr, curses, t, has_color, title, items, load, apply,
            _chrome.info(t("team_tui.recorded_hint")), all_label=t("team_tui.all_categories"),
            topic="recorded")
    return ""


_CHOICES = ("team", "recorded", "notepads", "masters")
#: v0.46.0 (B-066) — what the change of the group did, on a screen of its own.
_RESULT_KEYS = _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT


def _group(stdscr, curses, t, has_color, name: "str | None" = None) -> str:
    """v0.46.0 (B-066) — the team's group under another name: typed on the
    context row (Esc: nothing done), carried out by ``--team group`` — a
    master's, checked by root. What it did, or why not, on a screen of its
    own, wrapped, commands whole, until Esc: on the status line it was cut at
    the edge (measured on the real Mint, 4 December 2026).

    v0.49.0 (B-072) — *name*: the one typed when the team was created. A
    group x creates is not given to the team unasked (0.46.0): c does it."""
    from bob import team
    from bob.tui import fixlog as _fl
    if name is None:
        name = _input(stdscr, t, t("team_tui.group_prompt", group=team.group_name()))
    if not name or not name.strip():
        return ""
    ctx = _Context(stdscr, curses, t)
    to_run: "list" = []
    try:
        lines = team.command(["group", name.strip()], t, ask=ctx.ask, say=ctx.say)
    except team.TeamError as exc:
        # The command that creates the group on a line of its own, whole: the
        # refusal's text ends on it, and a wrapped line would cut it in two.
        cmd = exc.vars.get("cmd")
        text = t(f"team.err.{exc.key}", **{**exc.vars, "cmd": ""}).rstrip() if cmd else _team_err(t, exc)
        said = [("  ✖ " + text, "alert")]
        commands = [("      " + cmd, "verbatim")] if cmd else []
        if exc.key == "group_absent":
            to_run = [team.GroupCommand("create", name.strip())]      # v0.46.0 (B-060) — x creates it
    else:
        said = [("  ✔ " + lines[0], "ok")] + [("  " + ln, "body") for ln in lines[1:] if not ln.startswith("    ")]
        commands = [("  " + ln, "verbatim") for ln in lines[1:] if ln.startswith("    ")]
        decl = _loaded()
        to_run = team.group_commands(decl) if decl is not None else []
    said += [("  " + m.strip(" ⚠"), "warn") for m in ctx.said if m.strip()]
    _h, w = stdscr.getmaxyx()
    body = [("", "body")] + _fl._wrap(said, w) + commands
    title = "  bob --manage-team    " + t("team_tui.group_title")
    runnable, prefix = _runnable(to_run)
    keys = _with_run(_RESULT_KEYS) if runnable else _RESULT_KEYS
    act = _fl._read(stdscr, curses, t, title, body, keys, has_color, topic="team")
    if act == _keys.RUN and runnable:
        return _run_group(stdscr, curses, t, has_color, runnable, prefix)
    return ""


def _loaded():
    """The declaration, or None when it cannot be read."""
    from bob import team
    try:
        return team.load()
    except team.TeamError:
        return None


# ---------------------------------------------------------------------------
# v0.46.0 (B-060) — the group's commands, run from the screen
# ---------------------------------------------------------------------------

def _with_run(keys: "tuple[str, ...]") -> "tuple[str, ...]":
    """x among a screen's keys, before h."""
    i = keys.index(_keys.HELP)
    return keys[:i] + (_keys.RUN,) + keys[i:]


def _runnable(commands) -> "tuple[list, list[str]]":
    """The commands of *commands* this session can run, and the words run
    before each (sudo or doas; none as root): ``([], [])`` when none can."""
    from bob import team
    prefix = team.run_prefix() if OFFER_RUN and commands else None
    if prefix is None:
        return [], []
    return [c for c in commands if c.runnable()], prefix


def _pick_commands(stdscr, curses, t, has_color, title: str, commands, prefix: "list[str]") -> "list | None":
    """The group's commands, numbered, as they will run. v0.50.0 (asked by
    the user, 11 December 2026) — one, several or all of them, as every list
    of BOB: Space marks the one under the cursor, a marks them all, u
    unmarks; x takes the marked ones, else asks which (2, 1,3, 2-4, all —
    all written in already). Always in the screen's order: a group is
    created before an account is added to it. None: Esc."""
    from bob import manage_logs as ml
    from bob.selection import SelectionError, parse_selection
    from bob.tui import _chrome
    from bob.tui import fixlog as _fl
    how = t("team_tui.run_how", tool=prefix[0]) if prefix else t("team_tui.run_how_root")
    marked: "set[int]" = set()
    cursor, scroll, status = None, 0, ""
    numbers = range(1, len(commands) + 1)
    while True:
        h, w = stdscr.getmaxyx()
        keys = _RUN_MARKED_KEYS if marked else _RUN_KEYS
        body = [("", "body")] + _fl._wrap([("  " + how, "info")], w) + [("", "body")]
        rows: "list[int]" = []
        for n, c in zip(numbers, commands, strict=True):
            rows.append(len(body))
            on = n in marked
            body.append((f"{' ✔' if on else '  '}{n:>2}  " + " ".join(prefix + c.argv()),
                         "marked" if on else "verbatim"))
            if c.cuts_access():
                body += _fl._wrap([("      " + t("team_tui.run_cuts", account=c.account, group=c.group), "warn")], w)
        cursor = rows[0] if cursor is None else cursor
        body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, keys, w))
        scroll = 0 if cursor == rows[0] else _fl._follow(cursor, scroll, body_h)
        _fl._draw(stdscr, curses, t, title, body, keys, has_color, scroll, cursor, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, keys)
        from bob.tui import _help
        if _help.handled(act, stdscr, curses, t, has_color, 'team_run'):
            continue
        here = rows.index(cursor) + 1
        if act == _keys.BACK:
            return None
        if act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor = _fl._move(curses, act, ch, cursor, rows, body_h)
        elif act == _keys.TOGGLE:
            marked.symmetric_difference_update({here})
        elif act == _keys.ALL:
            marked = set(numbers)
        elif act == _keys.UNMARK:
            marked.clear()
        elif act == _keys.RUN:
            if marked:
                return [commands[n - 1] for n in sorted(marked)]
            raw = ml._context_input(stdscr, t, None, t("team_tui.run_select_prompt"), default="all")
            if not raw or not raw.strip():
                continue
            try:
                chosen = parse_selection(raw, numbers)
            except SelectionError as exc:
                status = _chrome.refused(t("selection." + exc.kind, **exc.vars))
                continue
            return [commands[n - 1] for n in sorted(chosen)]


def _run_group(stdscr, curses, t, has_color, commands, prefix: "list[str]") -> str:
    """v0.46.0 (B-060, decided with the user, 4 December 2026) — the group's
    commands run from the screen. Their exact words first, on a page of their
    own; x then y for all of them, and y again for each one that takes an
    account out (it cuts that account's access). Each runs on the terminal,
    BOB's screen suspended, through the person's own sudo or doas — it asks
    the password its rules require, BOB reads none — one after the other,
    the first that fails stopping the rest. Then the group is read again (a
    code 0 proves nothing) and each command written to the team journal by
    root (``sudo bob``), or said not written."""
    from bob import team
    from bob import team_journal as TJ
    from bob.tui import _chrome, switch
    from bob.tui import fixlog as _fl
    _h, w = stdscr.getmaxyx()
    title = "  bob --manage-team    " + t("team_tui.run_title")
    picked = _pick_commands(stdscr, curses, t, has_color, title, commands, prefix)
    if picked is None:
        return ""
    commands = picked                          # v0.50.0 — the ones chosen, in the screen's order
    if not _chrome.ask_confirm(stdscr, curses, t, t("team_tui.run_confirm", count=len(commands))):
        return _chrome.info(t("team_wizard.cancelled"))
    chosen = [c for c in commands if not c.cuts_access()
              or _chrome.ask_confirm(stdscr, curses, t, t("team_tui.run_confirm_cut",
                                                           account=c.account, group=c.group))]
    ctx = _Context(stdscr, curses, t)
    ran: "list[tuple]" = []
    for c in chosen:
        code, last = switch.run_command(stdscr, prefix + c.argv())
        done = team.group_effect(c)
        try:
            team.group_ran(c.argv(), code, t=t, say=ctx.say)
        except (team.TeamError, OSError, ValueError) as exc:
            ctx.say("  " + t("team.not_recorded", path=str(TJ.path()), reason=str(exc) or type(exc).__name__))
        ran.append((c, code, last, done))
        if code != 0 or not done:
            break
    items: "list[tuple[str, str]]" = []
    for c, code, last, done in ran:
        shown = " ".join(prefix + c.argv())
        if code == 0 and done:
            items.append(("  ✔ " + t("team_tui.run_done", command=shown), "ok"))
        elif code == 0:
            items.append(("  ✖ " + t("team_tui.run_not_seen", command=shown, group=c.group), "alert"))
        else:
            items.append(("  ✖ " + t("team_tui.run_failed", command=shown, code=code), "alert"))
            if last:
                items.append(("      " + last, "body"))
    not_run = [c for c in commands if c not in [r[0] for r in ran]]
    if not_run:
        items.append(("  " + t("team_tui.run_not_run"), "warn"))
        items += [("    " + " ".join(prefix + c.argv()), "verbatim") for c in not_run]
    if any(c.verb == "add" and code == 0 and done for c, code, _last, done in ran):
        items.append(("  " + t("team_tui.run_next_login"), "info"))
    decl = _loaded()
    team_group = team.group_name(decl) if decl is not None else None
    for c, _code, _last, done in ran:
        if c.verb == "create" and done and c.group != team_group:
            items.append(("  " + t("team_tui.run_created", group=c.group), "info"))
    if decl is not None and any(c.group == team_group for c in commands):
        items += [("", "body"), ("  " + t("team_tui.run_now"), "body")]
        ok = t("team.group.ok", group=team_group)
        items += [("  " + ln, "verbatim") if ln.startswith("    ") else ("  " + ln, "ok" if ln == ok else "warn")
                  for ln in team.group_lines(decl, t)]
    # Said once: a refusal to write the journal came once per command (real Mint).
    items += [("  " + m.strip(" ⚠"), "warn") for m in dict.fromkeys(ctx.said) if m.strip()]
    result: "list[tuple[str, str]]" = [("", "body")]
    for text, kind in items:
        result += [(text, kind)] if kind == "verbatim" else _fl._wrap([(text, kind)], w)
    _fl._read(stdscr, curses, t, title, result, _RESULT_KEYS, has_color, topic="team")
    return ""


def _last_mail(t) -> "list[tuple[str, str]]":
    """The scheduler, the last summary, the last mail not sent — from the
    team journal (unreadable without root: said)."""
    from bob import team_journal as TJ
    from bob import team_mail
    from bob.fixlog import clock
    where, path = team_mail.scheduled()
    key = {"systemd": "team_tui.mail_scheduled_systemd", "cron": "team_tui.mail_scheduled_cron",
           "crontab": "team_tui.mail_scheduled_crontab"}.get(where, "team_tui.mail_scheduled_none")
    rows = [(t(key, path=path), "body" if where else "warn")]
    journal = TJ.load()
    if journal.unreadable:
        return rows + [(t("team_tui.mail_journal_unreadable"), "warn")]
    summaries = [e for e in journal.events if e.kind == "mail" and e.data.get("what") == "summary"]
    failed = [e for e in journal.events if (e.kind == "mail" and e.data.get("outcome") != "sent")
              or e.kind == "mail_missed"]
    if summaries:
        last = summaries[-1]
        rows.append((t("team_tui.mail_last_summary", day=str(last.data.get("day", "")),
                       at=last.at[:10] + " " + clock(last.at)[:5],
                       outcome=t(f"team_tui.mail_outcome.{last.data.get('outcome')}")), "body"))
    if failed:
        from bob.journals import event_text
        rows.append((t("team_tui.mail_last_failed", at=failed[-1].at[:10] + " " + clock(failed[-1].at)[:5],
                       what=_names.plain(event_text(failed[-1], t))), "warn"))
    return rows


def _pick_address(stdscr, curses, t, has_color, current: str) -> "str | None":
    """The master's address from their address book (``~/.config/bob/emails``
    of the account behind sudo, the one --manage-cron keeps): the address,
    "off" for none, None when nothing changes. n adds one to the book — and
    the book writes that to its journal, as from --manage-cron."""
    from bob import team
    from bob.config import EmailStore
    from bob.tui import _chrome
    from bob.tui import fixlog as _fl
    title = "  bob --manage-team    " + t("team_tui.mail_pick_title")
    store = EmailStore.load()
    status = ""
    cursor = None
    while True:
        book = store.all()
        if current and current not in book:
            book.append(current)          # set before the book held it (bob --team mail)
        if cursor is None:
            cursor = book.index(current) + 1 if current else 0
        body = [("  " + t("team_tui.mail_pick_none"), "body")]
        body += [(f"  {'✔' if a == current else ' '} {a}", "ok" if a == current else "body") for a in book]
        h, w = stdscr.getmaxyx()
        tail = [("", "body"), ("  " + t("team_tui.mail_pick_hint", path=str(store._path)), "info")]
        rows = list(range(len(book) + 1))
        body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, _ADDRESS_KEYS, w))
        scroll = max(0, cursor - body_h + 1)
        _fl._draw(stdscr, curses, t, title, body + _fl._wrap(tail, w), _ADDRESS_KEYS, has_color,
                  scroll, cursor, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _ADDRESS_KEYS)
        from bob.tui import _help
        if _help.handled(act, stdscr, curses, t, has_color, "masters_address"):
            continue
        if act == _keys.BACK:
            return None
        if act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor = _fl._move(curses, act, ch, cursor, rows, body_h)
        elif act == _keys.SELECT:
            chosen = "off" if cursor == 0 else book[cursor - 1]
            if chosen == (current or "off"):
                return None
            return chosen
        elif act == _keys.TEST_MAIL:
            # v0.45.0 (asked by the user, 29 November 2026) — a test message,
            # sent as the masters' mail is: by root, through sendmail.
            if cursor == 0:
                status = _chrome.info(t("team_tui.mail_test_no_address_row"))
            else:
                from bob import mail_probe
                ok, said = mail_probe.from_screen(stdscr, t, book[cursor - 1], "masters",
                                                  account=team._actor() or "")
                status = _chrome.done(said) if ok else _chrome.refused(said) if said else ""
        elif act == _keys.NEW:
            typed = (_input(stdscr, t, t("team_tui.mail_pick_new_prompt")) or "").strip()
            if not typed:
                continue
            if not team.valid_address(typed):
                status = _chrome.refused(t("team.err.bad_address", address=typed))
                continue
            try:
                store.add(typed)
            except (ValueError, OSError) as exc:
                status = _chrome.refused(t("team_tui.mail_pick_not_added", address=typed,
                                           reason=getattr(exc, "strerror", None) or str(exc)))
                continue
            cursor = store.all().index(typed) + 1
            status = _chrome.info(t("team_tui.mail_pick_added", address=typed))


def _masters(stdscr, curses, t, has_color) -> str:
    """The masters and their mail (v0.45.0, B-045 and B-049): every change
    through the very commands (``--team master``, ``handover``, ``mail``,
    ``mail-when``, ``mail-at``); the screen stays, the outcome on the status line."""
    from bob import team
    from bob.tui import _chrome
    from bob.tui import fixlog as _fl
    title = "  bob --manage-team    " + t("team_tui.masters_title")
    cursor, status = 0, ""
    while True:
        try:
            decl = team.load()
        except team.TeamError as exc:
            return _chrome.refused(_team_err(t, exc))
        if decl is None:
            return _chrome.info(t("team_tui.home_masters_none"))
        masters = team.masters(decl)
        me = team._actor()
        # v0.50.0 — in columns: the name, its address, "you".
        from bob import _columns
        body = [("  ★ " + line, "ok") for line in _columns.table(
            [[_names.mark(m), t("team.mail_of", address=decl.mail[m]) if m in decl.mail else t("team_tui.no_address"),
              t("team_tui.you") if m == me else ""] for m in masters])]
        # v0.49.0 (B-073, asked by the user, 5 December 2026) — the time
        # row only for a choice that sends a daily summary; the time recorded
        # is kept as it is.
        summary = team.has_summary(decl)
        body += [("", "body"),
                 ("  " + t("team_tui.mail_when_row", when=t(f"team.mail_when.{team.mail_when(decl)}")), "body")]
        body += [("  " + t("team_tui.mail_at_row", at=team.mail_at(decl)), "body")] if summary else []
        body += [("", "body")]
        h, w = stdscr.getmaxyx()
        # The rows after the last one selectable are wrapped; those above keep
        # one line each, so the cursor's index stays the row's.
        tail = [("  " + text, kind) for text, kind in _last_mail(t)]
        tail += [(text, "warn") for text in team.mail_file_lines(decl, t)]
        tail += [("", "body"), ("  " + t("team_tui.masters_rules", count=team.MAX_MASTERS), "info")]
        body += _fl._wrap(tail, w)
        rows = list(range(len(masters))) + [len(masters) + 1] + ([len(masters) + 2] if summary else [])
        cursor = cursor if cursor in rows else rows[0]
        body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, _MASTERS_KEYS, w))
        _fl._draw(stdscr, curses, t, title, body, _MASTERS_KEYS, has_color, 0, cursor, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _MASTERS_KEYS)
        from bob.tui import _help
        if _help.handled(act, stdscr, curses, t, has_color, "masters"):
            continue
        if act == _keys.BACK:
            return ""
        if act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor = _fl._move(curses, act, ch, cursor, rows, body_h)
        elif act == _keys.SELECT:
            if cursor < len(masters):
                if masters[cursor] != me:
                    status = _chrome.info(t("team_tui.mail_own_only", account=masters[cursor]))
                    continue
                picked = _pick_address(stdscr, curses, t, has_color, decl.mail.get(me, ""))
                if picked:
                    status = _command(stdscr, curses, t, ["mail", picked])
            elif cursor == len(masters) + 1:
                from bob.tui.cron import _curses_choice_screen
                choice = _curses_choice_screen(stdscr, t, title, t("team_tui.mail_when_prompt"),
                                               [t(f"team.mail_when.{w_}") for w_ in team.MAIL_WHEN],
                                               team.MAIL_WHEN.index(team.mail_when(decl)))
                if choice is not None:
                    status = _command(stdscr, curses, t, ["mail-when", team.MAIL_WHEN[choice]])
            else:
                typed = _input(stdscr, t, t("team_tui.mail_at_prompt"))
                if typed and typed.strip():
                    status = _command(stdscr, curses, t, ["mail-at", typed.strip()])
        elif act == _keys.NEW:
            picked = _pick_accounts(stdscr, curses, t, has_color, decl, members_too=True)
            for account in picked[:1]:
                status = _command(stdscr, curses, t, ["master", "add", account])
        elif act == _keys.TEST_MAIL:
            if cursor >= len(masters) or masters[cursor] not in decl.mail:
                status = _chrome.info(t("team_tui.mail_test_none",
                                        account=masters[cursor] if cursor < len(masters) else me or ""))
            else:
                from bob import mail_probe
                ok, said = mail_probe.from_screen(stdscr, t, decl.mail[masters[cursor]], "masters",
                                                  account=masters[cursor])
                status = _chrome.done(said) if ok else _chrome.refused(said) if said else ""
        elif act == _keys.DELETE and cursor < len(masters):
            account = masters[cursor]
            if _chrome.ask_confirm(stdscr, curses, t, t("team_tui.confirm_master_remove", account=account)):
                status = _command(stdscr, curses, t, ["master", "remove", account])
        elif act == _keys.HANDOVER:
            picked = _pick_accounts(stdscr, curses, t, has_color, decl, members_too=True)
            for account in picked[:1]:
                if _chrome.ask_confirm(stdscr, curses, t, t("team_tui.confirm_handover", account=account)):
                    status = _command(stdscr, curses, t, ["handover", account])


def _run(stdscr, config, t, status: str = "") -> int:
    """The landing screen and its two choices, until q."""
    import curses
    from bob import manage_logs as ml
    try:
        curses.curs_set(0)
    except curses.error:
        pass
    has_color = ml._init_colors_ml()
    last = 0
    while True:
        choice = _home(stdscr, curses, t, config, has_color, status, cursor=last)
        status = ""
        if choice == "quit":
            return 0
        last = _CHOICES.index(choice)
        if choice == "team":
            _team(stdscr, curses, t, has_color)
        elif choice == "recorded":
            status = _recorded(stdscr, curses, t, has_color)
        elif choice == "notepads":
            from bob.tui import notepads as _notepads
            status = _notepads.run(stdscr, curses, t, has_color)
        elif choice == "masters":
            status = _masters(stdscr, curses, t, has_color)


def run(stdscr, config, t) -> int:
    """The landing screen and its choices, until q. v0.46.0 (user,
    4 December 2026) — run without root, r relaunches the whole menu with it
    on this wizard (bob/tui/switch.py, root_offer); once that menu is left,
    this one ends too."""
    from bob.tui import switch as _switch
    status = ""
    with _switch.root_offer("team") as command:
        while True:
            try:
                return _run(stdscr, config, t, status)
            except _keys.RelaunchAsRoot:
                ended, status = _switch.relaunched(stdscr, command, t)
                if ended:
                    return 0
