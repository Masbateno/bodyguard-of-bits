"""v0.50.0 (B-064) — a new account, from ``--manage-team``: ``+`` on the team,
or a name typed in ``n``'s list that no account has.

Decided with the user (6, 10 and 11 December 2026): the name is checked
(Debian's rule), the access chosen — a password (``passwd`` asks on the
terminal), an SSH key (pasted), or none for now — then the commands are shown
whole, run after x and y through the person's own sudo or doas, one after the
other, the first that fails stopping the rest. The account is read again (a
code 0 proves nothing), written to the team journal by root, and BOB offers to
add it to the team. BOB never sees, passes or writes a password. What each
command does and why is in bob/account_create.py, measured.
"""

from __future__ import annotations

from bob.tui import _keys

#: The access, three numbered rows (bob/tui/cron.py's closed question).
_ACCESS_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.pick(3), _keys.HELP) + _keys.NESTED_EXIT
#: The commands before they run: read (scrolled), then x asks to run them.
_RUN_KEYS = _keys.NAVIGATION + (_keys.RUN, _keys.HELP) + _keys.NESTED_EXIT
#: What was done: read, Esc goes back.
_DONE_KEYS = _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT

_TITLE = "  bob --manage-team    "


def _key_file(line: str) -> str:
    """The public key pasted, in a file of the account's own (0600 in a 0700
    folder of its cache) that ``install`` copies; removed afterwards. A public
    key is not a secret; the folder keeps another account from swapping it."""
    import os
    import tempfile
    from pathlib import Path
    base = Path.home() / ".cache" / "bob"
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, path = tempfile.mkstemp(prefix="new-account-", suffix=".pub", dir=base)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(line.strip() + "\n")
    return path


def _mode(mode: "int | None") -> str:
    return "—" if mode is None else f"{mode:o}"


def plan_lines(t, name: str, access: str, f, steps, prefix: "list[str]", fingerprint: str = "") \
        -> "list[tuple[str, str]]":
    """The page shown before anything runs: what will be made, the commands
    whole, then what BOB will not do."""
    from bob import account_create as AC
    how = t("account_new.run_how", tool=prefix[0]) if prefix else t("account_new.run_how_root")
    lines = [("  " + t("account_new.plan_head", name=name, shell=f.shell, home=AC.home_of(name, f)), "info"),
             ("  " + how, "info"), ("", "body")]
    for step in steps:
        lines.append(("    " + step.said(prefix), "verbatim"))
    lines.append(("", "body"))
    if f.home_open:
        lines.append(("  " + t(f"account_new.home_open.{f.mode_from}", mode=_mode(f.home_mode)), "warn"))
    else:
        lines.append(("  " + t(f"account_new.home_closed.{f.mode_from}", mode=_mode(f.home_mode)), "info"))
    lines.append(("  " + t(f"account_new.access_said.{access}", name=name, fingerprint=fingerprint), "info"))
    if access == "key":
        lines.append(("  " + t("account_new.key_star", name=name), "info"))
    lines.append(("  " + t("account_new.never_password"), "info"))
    return lines


def key_back(home: str, line: str) -> "bool | None":
    """As root (no account behind the session), the key read back from the
    account's authorized_keys; None where it cannot be read (the person's own
    account: the folder is 700, the new account's)."""
    import os
    from pathlib import Path
    from bob._atomic import read_text_capped
    if os.geteuid() != 0:
        return None
    try:
        text = read_text_capped(Path(home) / ".ssh" / "authorized_keys")
    except (OSError, ValueError):
        return None
    return line.strip() in (ln.strip() for ln in text.splitlines())


def result_lines(t, name: str, access: str, ran: list, steps, prefix: "list[str]", m,
                 key_read: "bool | None" = None) -> "list[tuple[str, str]]":
    """What was done, each command with its code, then the account as the
    host gives it now."""
    lines: "list[tuple[str, str]]" = []
    for step, code, last in ran:
        shown = step.said(prefix)
        if code == 0:
            lines.append(("  ✔ " + t("account_new.step_done", command=shown), "ok"))
        elif step.asks:
            lines.append(("  ✖ " + t("account_new.passwd_unchanged", command=shown, code=code, name=name), "warn"))
        else:
            lines.append(("  ✖ " + t("account_new.step_failed", command=shown, code=code), "alert"))
            if last:
                lines.append(("      " + last, "body"))
    not_run = steps[len(ran):]
    if not_run:
        lines.append(("  " + t("account_new.not_run"), "warn"))
        lines += [("    " + s.said(prefix), "verbatim") for s in not_run]
    lines.append(("", "body"))
    if not m.exists:
        lines.append(("  ✖ " + t("account_new.not_found", name=name), "alert"))
        return lines
    lines.append(("  ✔ " + t("account_new.found", name=name, uid=m.uid, group=m.group or "—", shell=m.shell or "—",
                              home=m.home or "—", mode=_mode(m.home_mode)), "ok"))
    if m.home_mode is not None and m.home_mode & 0o077:
        lines.append(("  ⚠ " + t("account_new.home_still_open", home=m.home, mode=_mode(m.home_mode)), "warn"))
    if access == "key" and not_run == [] and all(code == 0 for _s, code, _l in ran):
        if key_read is None:
            lines.append(("  " + t("account_new.key_not_read", name=name), "info"))
        elif key_read:
            lines.append(("  ✔ " + t("account_new.key_read", name=name), "ok"))
        else:
            lines.append(("  ✖ " + t("account_new.key_missing", name=name), "alert"))
    if access == "none":
        lines.append(("  " + t("account_new.no_way_in", name=name), "info"))
    return lines


def create(stdscr, curses, t, has_color, name: "str | None" = None) -> "tuple[str, str | None]":
    """The whole creation; (the status to show, the account made or None)."""
    import os
    from bob import account_create as AC
    from bob import manage_logs as ml
    from bob import ssh_keys as K
    from bob import team
    from bob.tui import _chrome, switch
    from bob.tui import fixlog as _fl
    from bob.tui.audit import handover
    from bob.tui.cron import _curses_choice_screen
    from bob.tui.team import OFFER_RUN, _Context
    prefix = team.run_prefix() if OFFER_RUN else None
    if prefix is None:
        return _chrome.refused(t("account_new.no_privilege")), None
    f = AC.facts()
    if not f.tool:
        return _chrome.refused(t("account_new.no_tool")), None
    if name is None:
        typed = ml._context_input(stdscr, t, None, t("account_new.name_prompt"))
        if not typed or not typed.strip():
            return "", None
        name = typed.strip()
    why = AC.check_name(name)
    if why:
        return _chrome.refused(t(f"account_new.bad.{why}", name=name)), None
    title = _TITLE + t("account_new.title", name=name)
    options = [t(f"account_new.access.{a}") for a in AC.ACCESS]
    picked = _curses_choice_screen(stdscr, t, title.lstrip(), t("account_new.access_prompt", name=name), options, 0,
                                   topic="account_access")
    if picked is None:
        return _chrome.info(t("team_wizard.cancelled")), None
    access = AC.ACCESS[picked]
    key_file, fingerprint, key_line = None, "", ""
    try:
        if access == "key":
            # v0.50.0 (asked by the user, 11 December 2026) — chosen among the
            # keys of the account running BOB (~/.ssh, the agent), or pasted.
            from bob.tui import pick
            from bob.tui.ssh_keys import choose_keys
            got = choose_keys(stdscr, curses, t, has_color, title, t("account_new.key_pick_head", name=name),
                              many=False, allowed_blobs=set(), topic="account_key_pick")
            if got is None:
                return _chrome.info(t("team_wizard.cancelled")), None
            key_line = got[0] if got != pick.OTHER else \
                (ml._context_input(stdscr, t, None, t("account_new.key_prompt", name=name)) or "")
            if not key_line.strip():
                return _chrome.info(t("team_wizard.cancelled")), None
            entry = K.parse_allowed(key_line)
            if entry is None or not entry.blob:
                return _chrome.refused(t("ssh_keys_ui.err.not_a_key")), None
            fingerprint = entry.fingerprint
            key_file = _key_file(key_line)
        steps = AC.plan(name, access, f, key_file)
        body = _fl._wrap(plan_lines(t, name, access, f, steps, prefix, fingerprint), stdscr.getmaxyx()[1])
        if _fl._read(stdscr, curses, t, title, body, _RUN_KEYS, has_color, topic="account_new") != _keys.RUN:
            return "", None
        if not _chrome.ask_confirm(stdscr, curses, t, t("account_new.run_confirm", name=name, count=len(steps))):
            return _chrome.info(t("team_wizard.cancelled")), None
        ran: list = []
        for step in steps:
            if step.asks:
                # passwd asks on the terminal itself; nothing captured.
                code, last = handover(stdscr, prefix + list(step.argv), t), ""
            else:
                code, last = switch.run_command(stdscr, prefix + list(step.argv),
                                                stdin=step.stdin.encode() if step.stdin else None)
            ran.append((step, code, last))
            if code != 0:
                break
    finally:
        if key_file:
            try:
                os.unlink(key_file)
            except OSError:
                pass
    m = AC.made(name)
    read = key_back(m.home, key_line) if access == "key" and m.exists and m.home else None
    ctx = _Context(stdscr, curses, t)
    try:
        team.account_created(name, access, ran[-1][1] if ran else 127, t=t, say=ctx.say)
    except (team.TeamError, OSError, ValueError) as exc:
        from bob import team_journal as TJ
        ctx.say("  " + t("team.not_recorded", path=str(TJ.path()), reason=str(exc) or type(exc).__name__))
    lines = result_lines(t, name, access, ran, steps, prefix, m, read) + [("", "body")] \
        + [("  " + x.strip(), "info") for x in ctx.said]
    _fl._read(stdscr, curses, t, title, _fl._wrap(lines, stdscr.getmaxyx()[1]), _DONE_KEYS, has_color,
              topic="account_new")
    if not m.exists:
        return _chrome.refused(t("account_new.not_found", name=name)), None
    return _chrome.done(t("account_new.made", name=name)), name
