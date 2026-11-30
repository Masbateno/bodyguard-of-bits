"""v0.43.0 (B-045) — ``bob --manage-team``: the team, managed step by step.

Asked by the user (22 November 2026, evening): a wizard that offers everything
the commands do — see the declaration and one's perimeter, create the team,
grant, revoke, remove, set what is recorded, read a journal. It calls the very
functions the commands call (bob/team.py, bob/journals.py): the same checks,
the same questions outside a declared perimeter, the same traces. Nothing is
done here that the commands could not do.
"""

from __future__ import annotations

import sys

from bob import journals as J
from bob import team
from bob._privilege import with_privilege
from bob._tty import safe_input


def _ask(t, key: str, **kw) -> str:
    return safe_input("  " + t(key, **kw) + " ").strip()


def _pick(t, items: "list[str]", key: str) -> "list[str]":
    """Numbered *items*; the answer may name several (``1,3``, ``2-4``, ``all``)."""
    from bob.selection import SelectionError, parse_selection
    for i, item in enumerate(items, 1):
        print(f"    {i:>2}  {item}")
    answer = _ask(t, key)
    if not answer:
        return []
    try:
        return [items[n - 1] for n in parse_selection(answer, range(1, len(items) + 1))]
    except SelectionError as exc:
        print("  ✖ " + t("selection." + exc.kind, **exc.vars))
        return []


def _do(t, lines_or_code) -> None:
    from bob import _names
    for line in lines_or_code:
        print("  " + _names.plain(line))


def _command(t, args: "list[str]") -> None:
    try:
        _do(t, team.command(args, t))
    except team.TeamError as exc:
        print("  ✖ " + t(f"team.err.{exc.key}", **exc.vars))


def _mail_from_book(t) -> None:
    """v0.45.0 (B-045, asked by the user, 29 November 2026) — the master's
    address from their address book, the one of --manage-cron; another one
    typed is added to it."""
    from bob.config import EmailStore
    store = EmailStore.load()
    other, none = t("team_wizard.mail_other"), t("team_wizard.mail_none")
    print("  " + t("team_tui.mail_pick_hint", path=str(store._path)))
    for choice in _pick(t, store.all() + [other, none], "team_wizard.pick_mail")[:1]:
        if choice == none:
            _command(t, ["mail", "off"])
            continue
        address = choice
        if choice == other:
            address = _ask(t, "team_tui.mail_pick_new_prompt")
            if not address:
                continue
            if not team.valid_address(address):
                print("  ✖ " + t("team.err.bad_address", address=address))
                continue
            try:
                store.add(address)
                print("  ✔ " + t("team_tui.mail_pick_added", address=address))
            except (ValueError, OSError) as exc:
                print("  ✖ " + t("team_tui.mail_pick_not_added", address=address,
                                 reason=getattr(exc, "strerror", None) or str(exc)))
                continue
        _command(t, ["mail", address])


def _members(t) -> "list[str]":
    decl = team.load()
    return sorted(decl.members) if decl else []


def _ask_account(t, decl, op: str) -> str:
    """An account by number (the host's human accounts not yet declared, for a
    grant; the members, for a revoke) or by name."""
    lo, hi = team.uid_range()
    names = team.candidate_accounts(decl) if op == "grant" else sorted(decl.members) if decl else []
    if names:
        if op == "grant":
            print("  " + t("team_tui.pick_head", low=lo, high=hi))
        for i, name in enumerate(names, 1):
            print(f"    {i:>2}  {name}")
    elif op == "grant":
        print("  ℹ " + with_privilege(t("team_tui.no_candidates", low=lo, high=hi)))
    answer = _ask(t, "team_wizard.ask_account_or_number")
    if answer.isdigit() and 1 <= int(answer) <= len(names):
        return names[int(answer) - 1]
    return answer


def _journals_menu(t) -> None:
    _do(t, J.show(t))
    cats = _pick(t, list(J.CATEGORIES), "team_wizard.pick_categories")
    if not cats:
        return
    state = _ask(t, "team_wizard.ask_on_off").lower()
    if state not in ("on", "off"):
        print("  ✖ " + t("team_wizard.cancelled"))
        return
    try:
        _do(t, J.set_categories(cats, state == "on", t))
    except team.TeamError as exc:
        print("  ✖ " + t(f"team.err.{exc.key}", **exc.vars))


def run(t) -> int:
    """The menu, until q. 0 always: what each step did is said as it goes."""
    from bob import output
    output.print_titled_box(t("team_wizard.title"))
    while True:
        print()
        try:
            decl = team.load()
        except team.TeamError as exc:
            print("  ✖ " + t(f"team.err.{exc.key}", **exc.vars))
            decl = None
        options = [("show", "team_wizard.opt.show")]
        options += [("init", "team_wizard.opt.init")] if decl is None else [
            ("grant", "team_wizard.opt.grant"), ("revoke", "team_wizard.opt.revoke"),
            ("remove", "team_wizard.opt.remove"),
            # v0.45.0 (B-049, B-045) — the masters and their mail.
            ("master_add", "team_wizard.opt.master_add"), ("master_remove", "team_wizard.opt.master_remove"),
            ("handover", "team_wizard.opt.handover"), ("mail", "team_wizard.opt.mail"),
            ("mail_when", "team_wizard.opt.mail_when"), ("mail_at", "team_wizard.opt.mail_at"),
            ("mail_test", "team_wizard.opt.mail_test")]
        options += [("journals", "team_wizard.opt.journals")]
        for i, (_op, key) in enumerate(options, 1):
            print(f"    {i}  {t(key)}")
        print(f"    q  {t('team_wizard.opt.quit')}")
        answer = _ask(t, "team_wizard.ask_choice").lower()
        if answer in ("q", ""):
            return 0
        if not answer.isdigit() or not 1 <= int(answer) <= len(options):
            print("  ✖ " + t("team_wizard.invalid"))
            continue
        op = options[int(answer) - 1][0]
        print()
        if op == "show":
            _do(t, team.show(t))
        elif op == "init":
            _command(t, ["init"])
        elif op in ("grant", "revoke"):
            account = _ask_account(t, decl, op)
            if not account:
                continue
            attrs = _pick(t, list(team.ATTRIBUTES),
                          "team_wizard.pick_grant" if op == "grant" else "team_wizard.pick_revoke")
            if attrs:
                _command(t, [op, account, ",".join(attrs)])
        elif op == "remove":
            members = _members(t)
            if not members:
                print("  ℹ " + t("team_wizard.no_members"))
                continue
            for account in _pick(t, members, "team_wizard.pick_remove")[:1]:
                if _ask(t, "team_wizard.confirm_remove", account=account).lower() in ("y", "yes", "o", "oui"):
                    _command(t, ["remove", account])
        elif op == "journals":
            _journals_menu(t)
        elif op in ("master_add", "handover"):
            account = _ask_account(t, decl, "revoke")        # the members, or a name
            if account:
                _command(t, ["master", "add", account] if op == "master_add" else ["handover", account])
        elif op == "master_remove":
            for account in _pick(t, team.masters(decl), "team_wizard.pick_master")[:1]:
                _command(t, ["master", "remove", account])
        elif op == "mail":
            _mail_from_book(t)
        elif op == "mail_test":
            # v0.45.0 (asked by the user, 29 November 2026) — a test message to
            # your own address, as the masters' mail goes (root, sendmail).
            me = team._actor()
            address = decl.mail.get(me or "") if decl else None
            if not address:
                print("  ℹ " + t("team_tui.mail_test_none", account=me or "—"))
            elif team.gate("config", "test_email", t):
                from bob import mail_probe, team_mail
                ok, said = mail_probe.send_test(address, t, "masters", account=me or "",
                                                offline=team_mail.OFFLINE)
                print(("  ✔ " if ok else "  ✖ ") + said)
        elif op == "mail_when":
            for when in _pick(t, list(team.MAIL_WHEN), "team_wizard.pick_mail_when")[:1]:
                _command(t, ["mail-when", when])
        elif op == "mail_at":
            at = _ask(t, "team_tui.mail_at_prompt")
            if at:
                _command(t, ["mail-at", at])
        sys.stdout.flush()
