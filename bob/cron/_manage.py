"""Cron management UI (plain text) — list, edit schedule/email, delete.

Extracted from bob/cron.py in v0.6.0 (#14 split). Includes the email-store
sub-menu (``_manage_email_store``) and the edit helpers
(``edit_cron_schedule``, ``edit_cron_email``) that the install wizard's
edit branch calls back into.
"""

from __future__ import annotations

import re

from bob._tty import prompt_wizard, read_line as _rl, safe_input
from bob.config import _EMAIL_RE  # M-1 (v0.5.5): single source of truth

from ._install import _CronQuit, _print_wrapped, prompt_emails  # noqa: F401 — _CronQuit re-exported
from bob._privilege import with_privilege

from . import _account, _timer
from ._io import remove_job, set_email, set_schedule, to_timer
from ._parse import (
    _validate_custom_cron,
    build_schedule_expr,
    cron_to_human,
    list_installed_crons,
)


def _manage_email_store(t) -> None:
    """Interactive sub-menu to manage the EmailStore (add / delete emails).

    Loops until the user explicitly quits with Enter or 'q'.
    The list is refreshed from disk before each iteration.
    """
    from bob import output
    from bob.config import EmailStore

    title = t("manage_cron.email_store_title")

    while True:
        store = EmailStore.load()
        emails = store.all()

        print()
        output.print_titled_box(title)
        print()

        if not emails:
            print(f"  ℹ {t('manage_cron.email_store_empty')}")
        else:
            # v0.43.0 — when and by whom each address was added
            from bob import _names
            from bob import journals as _J
            _book_journal = _J.load("cron")
            _w = max(len(a) for a in emails)
            for i, addr in enumerate(emails, 1):
                print(f"  {i}. {addr:<{_w}}   {_names.plain(_J.address_origin(addr, t, _book_journal))}")

        print()
        print(f"  {t('manage_cron.email_store_intro')}")
        print()
        print(f"    {'1':<8} {t('manage_cron.email_store_ex_delete')}")
        print(f"    {'1,3':<8} {t('manage_cron.email_store_ex_delete_list')}")
        print(f"    {'1-3':<8} {t('manage_cron.email_store_ex_delete_range')}")
        print(f"    {'all':<8} {t('manage_cron.email_store_ex_delete_all')}")
        print(f"    {'a':<8} {t('manage_cron.email_store_ex_add')}")
        print(f"    {'e 1':<8} {t('manage_cron.email_store_ex_test')}")
        print()
        print(f"  {t('manage_cron.email_store_quit')}")
        _raw = _rl("  > ")
        if _raw is None:
            return
        answer = _raw.strip().lower()

        if not answer or answer in ("q", "quit"):
            return

        if answer == "a":
            raw = safe_input(f"  {t('manage_cron.email_store_enter')} : ").strip()
            if not _EMAIL_RE.match(raw):  # M-1 (v0.5.5): use bob.config._EMAIL_RE
                print(f"  ✖ {t('manage_cron.email_store_invalid_email')}")
            else:
                store.add(raw)
                print(f"  ✔ {t('manage_cron.email_store_added', email=raw)}")
            continue

        # v0.45.0 (asked by the user, 29 November 2026) — "e N": a test message
        # to address N, as --test-email sends one (bob/mail_probe.py).
        if answer == "e" or (answer.startswith("e") and answer[1:].strip().isdigit()):
            number = answer[1:].strip() or ("1" if len(emails) == 1 else
                                            safe_input(f"  {t('manage_cron.email_store_test_number')} ").strip())
            if not number.isdigit() or not 1 <= int(number) <= len(emails):
                print(f"  ✖ {t('manage_cron.email_store_test_bad_number', count=len(emails))}")
                continue
            from bob import mail_probe, team, team_mail
            if team.gate("config", "test_email", t):
                ok, said = mail_probe.send_test(emails[int(number) - 1], t, "cron",
                                                offline=team_mail.OFFLINE)
                print(("  ✔ " if ok else "  ✖ ") + said)
            continue

        # v0.39.0 (user, 19 November 2026) — one rule for every selection
        # (bob/selection.py) and every deletion confirmed: "all", a number or
        # a range deleted at once, without asking.
        if not emails:
            print(f"  ℹ {t('manage_cron.email_store_empty')}")
            continue
        from bob.selection import SelectionError, parse_selection
        try:
            chosen = parse_selection(answer, range(1, len(emails) + 1))
        except SelectionError as exc:
            print(f"  ✖ {t('selection.' + exc.kind, **exc.vars)}")
            continue
        to_delete = [emails[i - 1] for i in chosen]
        ans = safe_input(f"  {t('tui.confirm_delete', names=', '.join(to_delete))} [y/N] ").strip().lower()
        if ans != "y":
            print(f"  ℹ {t('tui.cancelled')}")
            continue
        if answer == "all":
            for addr in to_delete:
                store.remove(addr)
            print(f"  ✔ {t('manage_cron.email_store_cleared', count=len(to_delete))}")
            continue
        for addr in to_delete:
            store.remove(addr)
            print(f"  ✔ {t('manage_cron.email_store_removed', email=addr)}")


def edit_cron_email(entry, t) -> None:
    """Change the notification email of an existing cron entry.

    Pressing 'q' at the email prompt cancels without modifying anything.
    Pressing Enter / 0 with no selection clears the notification email.
    """
    new_emails = prompt_emails(t)

    if new_emails is None:
        # User cancelled with 'q'
        print(f"  {t('manage_cron.cancelled')}")
        return

    new_email = ",".join(new_emails)

    err, subst = set_email(entry.key, new_email)    # v0.46.0: root finds the job itself
    if err:
        print(f"  ✖ Cannot update: {err}")
        return
    if entry.script_path.exists() and subst == 0:
        print(f"  ⚠ {t('manage_cron.email_not_found_in_script')}")

    label = new_email if new_email else t("manage_cron.no_email")
    print(f"  ✔ {t('manage_cron.email_updated', name=entry.name, email=label)}")

def edit_cron_schedule(entry, config, t) -> None:
    """Re-run the schedule wizard for an existing cron entry and patch its cron file."""
    print()
    print(f"  {t('install_cron.prompt_schedule')}")
    print(f"    1. {t('install_cron.schedule_daily')}")
    print(f"    2. {t('install_cron.schedule_weekdays')}")
    print(f"    3. {t('install_cron.schedule_monthdays')}")
    print(f"    4. {t('install_cron.schedule_custom')}")
    print()
    _rc = _rl("  > ")
    if _rc is None or _rc.strip().lower() in ("q", "quit"):
        print(f"  {t('manage_cron.cancelled')}")
        return
    raw_choice = _rc.strip()
    if not raw_choice:
        raw_choice = "1"
    if raw_choice not in ("1", "2", "3", "4"):
        print(f"  ✖ {t('install_cron.invalid_schedule')}")
        return
    choice = int(raw_choice)

    week_days   = None
    month_days  = None
    custom_expr = None
    hour   = entry.hour
    minute = entry.minute

    if choice == 2:
        print()
        print(f"  {t('install_cron.prompt_weekdays')}")
        raw_days = prompt_wizard("  > ")
        if raw_days is None:
            print(f"  {t('manage_cron.cancelled')}")
            return
        parts = re.split(r"[\s,]+", raw_days)
        week_days = [int(p) for p in parts if p.isdigit() and 1 <= int(p) <= 7]
        if not week_days:
            print(f"  ✖ {t('install_cron.invalid_days')}")
            return

    elif choice == 3:
        print()
        print(f"  {t('install_cron.prompt_monthdays')}")
        raw_days = prompt_wizard("  > ")
        if raw_days is None:
            print(f"  {t('manage_cron.cancelled')}")
            return
        parts = re.split(r"[\s,]+", raw_days)
        month_days = [int(p) for p in parts if p.isdigit() and 1 <= int(p) <= 31]
        if not month_days:
            print(f"  ✖ {t('install_cron.invalid_days')}")
            return

    elif choice == 4:
        print()
        print(f"  {t('install_cron.prompt_custom')}")
        custom_expr = prompt_wizard("  > ")
        if custom_expr is None:
            print(f"  {t('manage_cron.cancelled')}")
            return
        err = _validate_custom_cron(custom_expr)
        if err:
            print(f"  ✖ {t('install_cron.invalid_schedule')} ({err})")
            return

    if choice != 4:
        print()
        # M-1 (v0.7.0): when the existing schedule isn't a plain HH:MM (e.g.
        # "*/15 * * * *"), don't display a misleading "00:00" default. Fall
        # back to the conventional 03:00 and let the user override.
        if entry.time_simple:
            default_time = f"{entry.hour:02d}:{entry.minute:02d}"
        else:
            default_time = "03:00"
        raw_time = prompt_wizard(
            f"  {t('install_cron.prompt_time')} : ",
            default=default_time,
        )
        if raw_time is None:
            print(f"  {t('manage_cron.cancelled')}")
            return
        if not re.match(r"^\d{1,2}:\d{2}$", raw_time):
            print(f"  ✖ {t('install_cron.invalid_time')}")
            return
        h, m = raw_time.split(":")
        hour, minute = int(h), int(m)
        if not (0 <= hour <= 23 and 0 <= minute <= 59):
            print(f"  ✖ {t('install_cron.invalid_time')}")
            return

    schedule_expr = build_schedule_expr(
        choice, hour, minute,
        week_days=week_days, month_days=month_days, custom_expr=custom_expr,
    )
    human = cron_to_human(schedule_expr, lang=config.lang)
    print()
    print(f"  {t('install_cron.preview', schedule=human)}")
    print()

    ans = safe_input(f"  {t('manage_cron.confirm_update')} ").strip().lower()
    if ans != "y":
        return

    err = set_schedule(entry.key, schedule_expr)    # v0.46.0: root finds the job itself
    if err:
        print(f"  ✖ Cannot update {entry.cron_path}: {err}")
        return

    print(f"  ✔ {t('manage_cron.updated', name=entry.name, schedule=human)}")

def _move_to_timer_plain(entry, t) -> None:
    """v0.53.0 — what moving *entry* does, shown, then asked; root moves it."""
    from bob.cron._timer import PREFIX
    print()
    _print_wrapped(_timer.move_text(entry, t))
    if safe_input(f"  {t('manage_cron.to_timer_confirm', name=entry.name)} ").strip().lower() != "y":
        return
    err = to_timer(entry.key)
    slug = entry.crontab_slug or entry.cron_path.name[len("bob-"):]
    if err:
        print(f"  ✖ {t('manage_cron.to_timer_failed', name=entry.name, error=err)}")
    else:
        print(f"  ✔ {t('manage_cron.to_timer_done', name=entry.name, unit=f'{PREFIX}{slug}.timer')}")


def _run_manage_cron_plain(config, t) -> int:
    """Manage installed cron jobs — list, edit schedule/email, delete.

    Loops until the user explicitly quits (Enter / 'q').
    The cron list is refreshed from disk at the start of each iteration.
    """
    from bob import output
    output.init(no_color=config.no_color)

    title = t("manage_cron.title")

    while True:
        output.print_titled_box(title)
        print()

        crons = list_installed_crons()

        if not crons:
            print(f"  ℹ {t('manage_cron.no_crons', cmd=output.command(with_privilege('sudo bob --install-cron')))}")
            print()
            print(f"    {'m':<8} {t('manage_cron.prompt_ex_email_book')}")
            print()
            print(f"  {t('manage_cron.prompt_quit')}")
            _raw = _rl("  > ")
            if _raw is None or not _raw.strip() or _raw.strip().lower() in ("q", "quit"):
                return 0
            if _raw.strip().lower() == "m":
                _manage_email_store(t)
            continue

        lang = config.lang
        from bob import _names
        from bob import journals as _J
        _cron_journal = _J.load("cron")
        for i, entry in enumerate(crons, 1):
            human = cron_to_human(entry.schedule_expr, lang)
            legacy_tag = f"  [{t('manage_cron.legacy_tag')}]" if entry.legacy else ""
            legacy_tag += _account.as_root_tag(entry, t)   # v0.53.0
            legacy_tag += _timer.tag(entry, t)             # v0.53.0 — timer or cron
            print(f"  {i}. {entry.name:<20} {human}{legacy_tag}")
            # v0.43.0 — when and by whom it was created
            print(f"     {_names.plain(_J.cron_origin(entry, t, _cron_journal))}")
            if entry.email:
                for addr in entry.email.split(","):
                    addr = addr.strip()
                    if addr:
                        print(f"     → {t('manage_cron.email_label')}: {addr}")

        print()
        print(f"  {t('manage_cron.prompt_intro')}")
        print()
        print(f"    {'1':<8} {t('manage_cron.prompt_ex_edit')}")
        print(f"    {'e:1':<8} {t('manage_cron.prompt_ex_email')}")
        print(f"    {'d:1':<8} {t('manage_cron.prompt_ex_delete_one')}")
        print(f"    {'d:1,3':<8} {t('manage_cron.prompt_ex_delete_list')}")
        print(f"    {'d:1-3':<8} {t('manage_cron.prompt_ex_delete_range')}")
        print(f"    {'d:all':<8} {t('manage_cron.prompt_ex_delete_all')}")
        print(f"    {'m':<8} {t('manage_cron.prompt_ex_email_book')}")
        print()
        print(f"  {t('manage_cron.prompt_quit')}")
        _raw = _rl("  > ")
        if _raw is None:
            return 0
        answer = _raw.strip().lower()

        if not answer or answer in ("q", "quit"):
            return 0

        if answer == "m":
            _manage_email_store(t)
            continue

        delete_match = re.match(r"^d:?(.+)$", answer)
        email_match  = re.match(r"^e:(\d+)$", answer)
        edit_match   = re.match(r"^(\d+)$", answer)

        if delete_match:
            raw_del = delete_match.group(1).strip()

            # v0.39.0 — the rule every selection follows (bob/selection.py):
            # "1,3-5" was refused, a range reaching past the end too.
            from bob.selection import SelectionError, parse_selection
            try:
                to_delete = [crons[i - 1] for i in parse_selection(raw_del, range(1, len(crons) + 1))]
            except SelectionError as exc:
                print(f"  ✖ {t('selection.' + exc.kind, **exc.vars)}")
                continue

            if not to_delete:
                continue

            # Confirm
            if len(to_delete) == 1:
                ans = safe_input(
                    f"  {t('manage_cron.confirm_delete', name=to_delete[0].name)} "
                ).strip().lower()
            elif raw_del == "all":
                ans = safe_input(
                    f"  {t('manage_cron.confirm_delete_all', count=len(to_delete))} "
                ).strip().lower()
            else:
                names = ", ".join(e.name for e in to_delete)
                ans = safe_input(
                    f"  {t('manage_cron.confirm_delete_multi', count=len(to_delete), names=names)} "
                ).strip().lower()

            if ans == "y":
                for entry in to_delete:
                    remove_job(entry.key)    # v0.46.0: the job and its script, by root
                if len(to_delete) == 1:
                    print(f"  ✔ {t('manage_cron.deleted', name=to_delete[0].name)}")
                else:
                    print(f"  ✔ {t('manage_cron.deleted_count', count=len(to_delete))}")

        elif email_match:
            idx = int(email_match.group(1)) - 1
            if not (0 <= idx < len(crons)):
                print(f"  ✖ {t('manage_cron.invalid')}")
                continue
            entry = crons[idx]
            print()
            print(f"  {t('manage_cron.edit_email', name=entry.name)}")
            edit_cron_email(entry, t)

        elif edit_match:
            idx = int(edit_match.group(1)) - 1
            if not (0 <= idx < len(crons)):
                print(f"  ✖ {t('manage_cron.invalid')}")
                continue
            entry = crons[idx]
            print()
            print(f"  {t('manage_cron.edit_what', name=entry.name)}")
            print(f"    1. {t('manage_cron.edit_schedule_option')}")
            print(f"    2. {t('manage_cron.edit_email_option')}")
            # v0.53.0 (B-055 block B; the user's choice, 14 December 2026) —
            # a cron job on a systemd host can move to a timer, when asked.
            movable = _timer.movable(entry)
            if movable:
                print(f"    3. {t('manage_cron.to_timer_option')}")
            _sub = _rl("  > ")
            if _sub is None:  # Esc = back to root
                continue
            sub = _sub.strip()
            if sub == "1":
                edit_cron_schedule(entry, config, t)
            elif sub == "2":
                edit_cron_email(entry, t)
            elif sub == "3" and movable:
                _move_to_timer_plain(entry, t)
            else:
                print(f"  ✖ {t('manage_cron.invalid')}")

        else:
            print(f"  ✖ {t('manage_cron.invalid')}")

def run_manage_cron(config, t) -> int:
    """Dispatcher: curses TUI in a TTY, plain text fallback otherwise."""
    import sys as _sys
    if not _sys.stdout.isatty():
        return _run_manage_cron_plain(config, t)
    import curses as _curses
    import os as _os
    from bob.tui import switch
    _os.environ.setdefault("ESCDELAY", "25")
    try:
        # v0.44.0 (B-051) — through the switcher (F2-F5, Ctrl+G).
        return _curses.wrapper(lambda scr: switch.run(scr, "cron", None, config, t))
    except _CronQuit:
        return 0
    except (_curses.error, OSError):
        return _run_manage_cron_plain(config, t)
