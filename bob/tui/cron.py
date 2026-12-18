"""
Curses TUI components for BOB cron management.

Contains all curses-based UI code for --install-cron and --manage-cron:
- _run_install_cron_curses: full curses install wizard
- _run_manage_cron_curses:  full curses management TUI
- All helper sub-screens and primitives (_curses_*)

Plain-text flows and core data types live in bob.cron.
"""

from __future__ import annotations

import re
from bob import _names
from bob.tui import _chrome, _keys
from bob.tui._palette import CONTEXT_INFO, marked_attr
from bob._privilege import with_privilege
from datetime import datetime  # noqa: F401 — kept: tests/test_cron.py pins it at module level
from enum import IntEnum
from typing import NamedTuple


class _Schedule(IntEnum):
    """M-5 (v0.5.8): schedule choices for the install/edit wizard.

    Values are the 1-based menu indices the user sees ("1. Daily…").
    Promoted from a local `_, _SCHEDULE_WEEKDAYS, _SCHEDULE_MONTHDAYS,
    _SCHEDULE_CUSTOM = 1, 2, 3, 4` tuple unpack inside the wizard.
    """
    DAILY = 1
    WEEKDAYS = 2
    MONTHDAYS = 3
    CUSTOM = 4

from bob.cron import (
    _EMAIL_RE,
    list_installed_crons,
    cron_to_human,
    build_schedule_expr,
    resolve_audit_binary,
    make_slug,
    suggest_name,
    _validate_custom_cron,
    describe_reporting,
    # File-patching helpers — single source of truth, see v0.4.8 cleanup pass
    # that merged the duplicated implementations. v0.46.0 (B-055 step 4, bloc
    # B): what the screen asks root for — a new job, a job's schedule or
    # addresses, its removal, by the job's key (bob/cron/_io.py).
    cron_job_location,
    install_job,
    remove_job,
    set_email,
    set_schedule,
    to_timer,
)
from bob.cron import _account, _timer


class _WizardEntry(NamedTuple):
    """Minimal entry context passed to the schedule wizard during installation.

    ``time_simple`` mirrors the field ``CronEntry`` carries, because
    ``_curses_schedule_wizard`` serves both and reads it unconditionally:

        hour = entry.hour if entry and entry.time_simple else 3

    It was added to ``CronEntry`` in v0.7.0 (M-1) and never added here, so
    every interactive ``--install-cron`` died with an AttributeError the moment
    a schedule was picked — for 40 released versions. The plain-text wizard was
    unaffected, and the whole suite drove that path (a pipe is not a TTY, so
    ``run_install_cron`` dispatches away from curses), which is exactly why the
    crash survived so long. True is the honest value: a fresh install has no
    parsed schedule, and the 3:00 default below IS a plain HH:MM.
    """
    name: str
    hour: int = 3
    minute: int = 0
    time_simple: bool = True


# ---------------------------------------------------------------------------
# What each screen accepts. Declared once per screen; the footer and the
# dispatch are both derived from it, so they cannot disagree.
#
# ``q`` and ``l`` appear only on a wizard's first page: deeper in, Esc steps
# back and nothing leaves outright, so one keystroke cannot abandon a
# half-entered cron job from three screens down.
# ---------------------------------------------------------------------------
# v0.39.0 — a numbered menu announces its digits (_menu_keys): the schedule's
# four types; _CHOICE_KEYS is the widest menu (nine), for the banner guards.
_SCHEDULE_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.pick(4), _keys.HELP) + _keys.NESTED_EXIT
_CONFIRM_KEYS  = (_keys.CONFIRM,) + _keys.NESTED_EXIT
# A text input takes Enter to submit and Esc to go back. Enter was
# dispatched and never declared, so the banner offered only a way out.
_INPUT_KEYS    = (_keys.SUBMIT,) + _keys.NESTED_EXIT
# v0.45.0 (asked by the user, 29 November 2026) — e: a test message to the
# address under the cursor (bob/mail_probe.py), wherever an address is chosen.
_EMAIL_KEYS    = _keys.NAVIGATION + (_keys.TOGGLE, _keys.labelled(_keys.NEW, "address"), _keys.SELECT, _keys.TEST_MAIL,
                                     _keys.HELP) + _keys.NESTED_EXIT
_STORE_KEYS    = _keys.NAVIGATION + (
    _keys.TOGGLE, _keys.ALL, _keys.labelled(_keys.NEW, "address"), _keys.labelled(_keys.DELETE, "address"), _keys.TEST_MAIL,
    _keys.HELP,
) + _keys.NESTED_EXIT
_EDIT_KEYS     = _keys.NAVIGATION + (_keys.SELECT,) + _keys.NESTED_EXIT
_CHOICE_KEYS   = _keys.NAVIGATION + (_keys.SELECT, _keys.pick(9), _keys.HELP) + _keys.NESTED_EXIT
# v0.53.0 (B-055 step 5, block A) — the account bob-audit, once the job is
# written: its commands read, x runs them (asked once); then what was done.
_ACCOUNT_KEYS  = _keys.NAVIGATION + (_keys.RUN, _keys.HELP) + _keys.NESTED_EXIT
_ACCOUNT_DONE_KEYS = _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT
# Space marks an entry for deletion here exactly as it does in
# --manage-logs; v0.16.3 shipped the dispatch without the hint, so the
# screen did something it never advertised.
_MANAGE_KEYS   = _keys.NAVIGATION + (
    _keys.EDIT, _keys.TOGGLE, _keys.ALL, _keys.labelled(_keys.DELETE, "job"), _keys.labelled(_keys.NEW, "job"), _keys.BOOK,
    _keys.HELP,
) + _keys.LANDING_EXIT


def _with_unmark(actions, n_sel: int):
    """Insert UNMARK before the exit actions when something is marked."""
    if not n_sel:
        return actions
    exits = _keys.LANDING_EXIT + _keys.NESTED_EXIT
    head = tuple(a for a in actions if a not in exits)
    tail = tuple(a for a in actions if a in exits)
    return head + (_keys.UNMARK,) + tail


def _menu_keys(count: int):
    """A numbered menu's banner: move, Enter, the menu's own digits, back.

    v0.39.0 (user, 19 November 2026: a screen accepts exactly the keys it
    announces) — the digits were accepted and never announced."""
    return _keys.NAVIGATION + (_keys.SELECT, _keys.pick(count), _keys.HELP) + _keys.NESTED_EXIT


def _manage_actions(n_sel: int):
    """The job list's banner. With entries marked, Enter (edit one job) and m
    (the address book) do nothing, so they are not announced; u is."""
    if not n_sel:
        return _MANAGE_KEYS
    return tuple(a for a in _with_unmark(_MANAGE_KEYS, n_sel) if a not in (_keys.EDIT, _keys.BOOK))


def _draw_footer(stdscr, t, actions, has_color: bool, *, context: str = "",
                 tone: "str | None" = None) -> None:
    """Draw the bottom chrome: the key banner and the line reserved above it.

    v0.16.3 — every screen used to spell its own hints out in English. They
    disagreed about which keys existed, and a French operator read French
    content under an English hint line. Both problems come from one place: the
    line was written by hand beside the dispatch instead of derived from it.

    The hints are an orange banner now, mirroring the cyan header, and *context*
    goes on the reserved line above it rather than over the top of it — this
    screen's text prompts used to be drawn at ``h - 1``, erasing the very keys
    they were asking the operator to use.
    """
    import curses as _curses

    from bob.tui import _chrome
    _chrome.draw(stdscr, _curses, t, actions, has_color, context=context, tone=tone)


def _prompt_row(stdscr, t, actions) -> int:
    """Row a text prompt belongs on: the reserved line, not the banner."""
    from bob.tui import _chrome
    h, w = stdscr.getmaxyx()
    return _chrome.context_row(t, actions, h, w)


def _draw(stdscr, row: int, col: int, text: str, attr: int = 0) -> None:
    """Safe stdscr.addstr — silently ignores terminal size errors."""
    try:
        stdscr.addstr(row, col, text, attr)
    except Exception:
        pass


def _read_key(stdscr) -> int:
    """Read one keypress and return it as int. Returns -1 on error or unrecognized input."""
    try:
        ch = stdscr.get_wch()
    except Exception:
        return -1
    if isinstance(ch, str) and len(ch) == 1:
        ch = ord(ch)
    if not isinstance(ch, int):
        return -1
    # v0.33.0 — an arrow sent as ESC [ A by a terminal that ignores keypad
    # mode is one key, not Esc then a letter (bob/tui/_keys.complete_escape).
    import curses
    return _keys.complete_escape(stdscr, curses, ch)


def _is_printable_input_char(ch_i: int) -> bool:
    """I-1 (v0.5.7): True for chars safe to append to a readline buffer.

    Excludes curses KEY_* codes (>= 256) which previously leaked through
    `chr(ch_i)` as Greek/Unicode glyphs (KEY_UP=259, KEY_F1=265 etc.) when
    `_read_key` collapsed keypad ints and printable strs into a single int.
    Bound to printable Latin-1 only.
    """
    return 32 <= ch_i < 256 and chr(ch_i).isprintable()


# ---------------------------------------------------------------------------
# Low-level curses primitives
# ---------------------------------------------------------------------------

def _curses_readline(stdscr, t, actions, prompt: str, default: str = "") -> "str | None":
    """Single-line text input on the reserved line. Esc → None, Enter → str.

    It draws its own chrome. The caller used to pass a row and draw the key
    banner itself, and one screen — ``--install-cron``'s name entry — simply
    forgot: it erased, drew its header and prompt, and read a line with no key
    hints anywhere on screen. Taking *actions* instead of a row makes that
    unrepresentable, and puts the prompt on the reserved line rather than on
    the banner, which is where seven of these used to land.
    """
    import curses as _curses

    from bob.tui import _chrome

    _curses.curs_set(1)
    buf = list(default)
    has_color = _curses.has_colors()
    while True:
        h, w = stdscr.getmaxyx()
        text = "".join(buf)
        # French puts a space before the colon; the separator is a
        # translation, not a character.
        display = f"  {prompt}{t('cron_ui.prompt_sep')}{text}"
        _chrome.draw(stdscr, _curses, t, actions, has_color, context=display, tone=_chrome.PROMPT)
        try:
            stdscr.move(_chrome.context_row(t, actions, h, w),
                        min(len(display), w - 2))
        except _curses.error:
            pass
        stdscr.refresh()
        ch_i = _read_key(stdscr)
        if ch_i == 27:
            _curses.curs_set(0)
            return None
        elif ch_i in (10, 13) or ch_i == _curses.KEY_ENTER:
            _curses.curs_set(0)
            return text
        elif ch_i in (127, 8) or ch_i == _curses.KEY_BACKSPACE:
            if buf:
                buf.pop()
        elif _is_printable_input_char(ch_i):
            buf.append(chr(ch_i))


def _curses_status_flash(stdscr, t, msg: str) -> None:
    """Display *msg* on the body area and wait for a keypress."""
    import curses as _curses

    from bob.tui import _chrome

    import textwrap

    from bob.tui import fixlog as _fl

    has_color = _curses.has_colors()
    attrs = _fl._attrs(_curses, has_color)
    stdscr.erase()
    h, w = stdscr.getmaxyx()
    _chrome.draw_header(stdscr, _curses, "", has_color)
    # v0.17.0: this used to be ``msg[:w - 3]``. The MTA notice is two sentences
    # long, so on an 80-column terminal the operator read the first half of the
    # advice and never learned there was a second half. Wrap, and stop at the
    # last row the chrome leaves free rather than writing off-screen.
    # Any key continues, so that is what the banner says — it lists no
    # bindings because this screen has none.
    _banner = ["  " + t("cron_ui.press_any_key")]
    _room = max(1, h - 2 - _chrome.text_height(_banner))
    # v0.44.0 (the user, 27 November 2026) — each paragraph in the colour its
    # first glyph gives it (✔ green, ⚠ yellow, ✖ red, ℹ cyan), and the
    # commands it names in violet (CONVENTIONS.md).
    _rendered: "list[tuple[str, str]]" = []
    for _para in msg.split("\n"):
        _kind = _fl.glyph_kind(_para)
        _para = _mark_commands(_para)
        _lines = _fl.carry_marks(textwrap.wrap(_para, max(20, w - 4))) or [""]
        _rendered.extend((_line, _kind) for _line in _lines)
    for _i, (_line, _kind) in enumerate(_rendered):
        if _i >= _room:
            break
        _fl.put_marked(stdscr, _curses, 2 + _i, 2, _line, attrs[_kind], has_color, w,
                       tools=_fl.tools_in(_kind, menu=False))          # v0.50.0 — a message: the tools' blue
    _chrome.draw_text(stdscr, _curses, has_color, _banner)
    stdscr.refresh()
    try:
        stdscr.get_wch()
    except _curses.error:
        pass


#: v0.44.0 — the commands the wizard's messages name, to draw them in violet:
#: ``bob`` (or the account's own copy, behind the host's privilege word) and
#: its options, and the ``--webhook URL`` a script line takes. A value given
#: with ``=`` never ends on the sentence's full stop.
_COMMAND_RE = re.compile(
    r"(?:\b(?:sudo|doas|run0|pkexec) )?(?:~/\.local/bin/)?\bbob(?: --?[a-z][\w-]*(?:=[\w:/.-]*\w)?)+"
    r"|--webhook URL")


def _mark_commands(text: str) -> str:
    """*text* with the commands it names marked verbatim — unless it already
    marks one itself (a whole command with its values, which the pattern would
    cut short)."""
    if _names.VERBATIM in text:
        return text
    return _COMMAND_RE.sub(lambda m: _names.tone(m.group(0), "verbatim"), text)


def _init_colors_cron() -> None:
    """Initialize curses color pairs for --manage-cron TUI."""
    import curses

    # v0.16.1: shared chart — see bob/tui/_palette.py. Pair 4 is the one
    # screen-specific slot; here it flags a legacy or warning row.
    from ._palette import init_palette

    init_palette(curses, notice=curses.COLOR_RED)


# ---------------------------------------------------------------------------
# File-patching wrappers — delegated to bob.cron (see import block above).
# ---------------------------------------------------------------------------

def _apply_cron_schedule(entry, schedule_expr: str) -> str:
    """Thin wrapper kept for the existing curses call site (line ~601)."""
    return set_schedule(entry.key, schedule_expr)  # v0.46.0: root finds the job itself


def _apply_cron_email_str(entry, new_email: str) -> str:
    """Thin wrapper kept for the existing curses call site (line ~607).

    Drops the substitution count returned by the underlying helper —
    the curses TUI displays a generic "updated" toast regardless.
    """
    err, _ = set_email(entry.key, new_email)       # v0.46.0: root finds the job itself
    return err


# ---------------------------------------------------------------------------
# Schedule wizard (shared by install and edit flows)
# ---------------------------------------------------------------------------

def _curses_schedule_wizard(stdscr, entry, config, t, title_prefix: "str | None" = None) -> "str | None":
    """Full schedule wizard inside curses. Returns new cron expression or None."""
    import curses as _curses
    has_color = _curses.has_colors()

    def _hdr(suffix=""):
        h2, w2 = stdscr.getmaxyx()
        _prefix = title_prefix or t("cron_ui.edit_schedule")
        _sep = t("cron_ui.prompt_sep")
        label = (f"  {_prefix}{_sep}{entry.name}  {suffix}" if entry
                 else f"  {_prefix}  {suffix}")
        _chrome.draw_header(stdscr, _curses, label, has_color)

    def _ftr(actions=_INPUT_KEYS):
        _draw_footer(stdscr, t, actions, has_color)

    # Step 1 — schedule type
    options = [
        t("install_cron.schedule_daily"),
        t("install_cron.schedule_weekdays"),
        t("install_cron.schedule_monthdays"),
        t("install_cron.schedule_custom"),
    ]
    sel = 0
    while True:
        stdscr.erase()
        h, w = stdscr.getmaxyx()
        _hdr()
        _draw(stdscr, 2, 2, t("install_cron.prompt_schedule"))
        for i, opt in enumerate(options):
            is_cur = (i == sel)
            attr = (_curses.color_pair(1) | _curses.A_BOLD) if (is_cur and has_color) else (_curses.A_REVERSE if is_cur else _curses.A_NORMAL)
            _draw(stdscr, 4 + i, 2, f"  {i + 1}. {opt}  "[:w - 3], attr)
        _ftr(_menu_keys(len(options)))
        stdscr.refresh()
        ch_i = _read_key(stdscr)
        if ch_i in (ord("h"), ord("H")):       # v0.45.0 (B-059) — this screen's help
            from bob.tui import _help
            _help.show(stdscr, _curses, t, has_color, 'cron_schedule')
            continue
        if ch_i == 27:
            return None
        elif ch_i in (_curses.KEY_UP, ord("k")):
            sel = max(0, sel - 1)
        elif ch_i in (_curses.KEY_DOWN, ord("j")):
            sel = min(3, sel + 1)
        elif ch_i in (_curses.KEY_PPAGE, _curses.KEY_NPAGE, ord("g"), ord("G")):
            # Short menu: a page and an edge are the same move.
            sel = 0 if ch_i in (_curses.KEY_PPAGE, ord("g")) else 3
        elif ch_i in (10, 13, _curses.KEY_ENTER):
            choice = sel + 1
            break
        elif ch_i in (ord("1"), ord("2"), ord("3"), ord("4")):
            choice = ch_i - ord("0")
            break

    # Step 2 — extra input depending on choice
    week_days = None
    month_days = None
    custom_expr = None
    # M-1 (v0.7.0): when the parsed schedule isn't a plain HH:MM (time_simple
    # False), fall back to the conventional defaults rather than the
    # misleading placeholder (0, 0) carried in the entry.
    hour = entry.hour if entry and entry.time_simple else 3
    minute = entry.minute if entry and entry.time_simple else 0

    if choice == _Schedule.WEEKDAYS:
        stdscr.erase()
        h, w = stdscr.getmaxyx()
        _hdr()
        _draw(stdscr, 2, 2, t("install_cron.prompt_weekdays"))
        _draw(stdscr, 3, 4, t("cron_ui.hint_weekdays"))
        _ftr()
        raw = _curses_readline(stdscr, t, _INPUT_KEYS, t("cron_ui.field_days"))
        if raw is None:
            return None
        parts = re.split(r"[\s,]+", raw)
        week_days = [int(p) for p in parts if p.isdigit() and 1 <= int(p) <= 7]
        if not week_days:
            return None

    elif choice == _Schedule.MONTHDAYS:
        stdscr.erase()
        h, w = stdscr.getmaxyx()
        _hdr()
        _draw(stdscr, 2, 2, t("install_cron.prompt_monthdays"))
        _draw(stdscr, 3, 4, t("cron_ui.hint_monthdays"))
        _ftr()
        raw = _curses_readline(stdscr, t, _INPUT_KEYS, t("cron_ui.field_days"))
        if raw is None:
            return None
        parts = re.split(r"[\s,]+", raw)
        month_days = [int(p) for p in parts if p.isdigit() and 1 <= int(p) <= 31]
        if not month_days:
            return None

    elif choice == _Schedule.CUSTOM:
        stdscr.erase()
        h, w = stdscr.getmaxyx()
        _hdr()
        _draw(stdscr, 2, 2, t("install_cron.prompt_custom"))
        _draw(stdscr, 3, 4, t("cron_ui.hint_custom"))
        _ftr()
        raw = _curses_readline(stdscr, t, _INPUT_KEYS, t("cron_ui.field_expression"))
        if raw is None:
            return None
        err = _validate_custom_cron(raw)
        if err:
            stdscr.erase()
            from bob.tui import fixlog as _fl
            _refused = _fl._attrs(_curses, _curses.has_colors())[_fl.glyph_kind("✖")]
            _draw(stdscr, 2, 2, f"✖ {err}", _refused)
            _draw(stdscr, 4, 2, t("cron_ui.press_any_cancel"))
            stdscr.refresh()
            try:
                stdscr.get_wch()
            except _curses.error:
                pass
            return None
        custom_expr = raw

    # Step 3 — time (not for custom)
    if choice != _Schedule.CUSTOM:
        default_time = f"{hour:02d}:{minute:02d}"
        stdscr.erase()
        h, w = stdscr.getmaxyx()
        _hdr()
        _draw(stdscr, 2, 2, t("install_cron.prompt_time") + "  "
                            + t("cron_ui.default_suffix", value=default_time))
        _ftr()
        raw_time = _curses_readline(stdscr, t, _INPUT_KEYS, t("cron_ui.field_time"), default=default_time)
        if raw_time is None:
            return None
        if not raw_time:
            raw_time = default_time
        if not re.match(r"^\d{1,2}:\d{2}$", raw_time):
            return None
        hh, mm = raw_time.split(":")
        hour, minute = int(hh), int(mm)
        if not (0 <= hour <= 23 and 0 <= minute <= 59):
            return None

    schedule_expr = build_schedule_expr(
        choice, hour, minute,
        week_days=week_days, month_days=month_days, custom_expr=custom_expr,
    )
    human = cron_to_human(schedule_expr, lang=config.lang)

    # Step 4 — confirm
    while True:
        stdscr.erase()
        h, w = stdscr.getmaxyx()
        _hdr()
        _draw(stdscr, 2, 2, t("install_cron.preview", schedule=human))
        _draw(stdscr, 4, 2, t("manage_cron.confirm_update_question"))
        _ftr(_CONFIRM_KEYS)
        stdscr.refresh()
        ch_i = _read_key(stdscr)
        # v0.39.0 (user, 19 November 2026) — the banner says y and Esc, and
        # those are the keys: Enter also applied the schedule, and any other
        # key abandoned it, neither announced. Anything else is ignored.
        if ch_i in (ord("y"), ord("Y")):
            return schedule_expr
        if ch_i == 27:
            return None


# ---------------------------------------------------------------------------
# Email sub-screens
# ---------------------------------------------------------------------------

def _curses_email_list_sub(stdscr, current_email: str, t) -> "str | None":
    """Select notification emails for a cron entry. Returns comma-sep str or None."""
    import curses as _curses
    from bob.config import EmailStore

    has_color = _curses.has_colors()

    store = EmailStore.load()
    # Pre-populate: current saved emails + any in entry not in store
    saved = list(store.all())
    current_set = {e.strip() for e in current_email.split(",") if e.strip()}
    for addr in current_set:
        if addr not in saved:
            saved.append(addr)

    selected: set[str] = set(current_set)
    cursor = 0
    scroll = 0
    status = ""

    while True:
        n = len(saved)
        if n == 0:
            cursor = 0
        elif cursor >= n:
            cursor = n - 1

        stdscr.erase()
        h, w = stdscr.getmaxyx()
        from bob.tui import _chrome as _ch
        body_h = max(1, h - _ch.BODY_TOP - _ch.chrome_height(t, _EMAIL_KEYS, w))

        hdr = f"  {t('cron_ui.select_emails')}    " + t("tui.email_selected", count=len(selected))
        _chrome.draw_header(stdscr, _curses, hdr, has_color)

        if not saved:
            _draw(stdscr, 2, 2, t("cron_ui.no_saved_emails"))
            _draw(stdscr, 3, 2, f"→ {t('cron_ui.hint_add_email')}")
            _draw(stdscr, 4, 2, f"→ {t('cron_ui.hint_skip_email')}")
        else:
            for row in range(body_h):
                idx = scroll + row
                if idx >= n:
                    break
                addr = saved[idx]
                _is_marked = addr in selected
                mark = "✔ " if _is_marked else "  "
                line = f"  {mark}{addr}"
                is_cur = (idx == cursor)
                if is_cur:
                    attr = (_curses.color_pair(1) | _curses.A_BOLD) if has_color else _curses.A_REVERSE
                elif _is_marked:
                    attr = marked_attr(_curses, has_color)
                else:
                    attr = _curses.A_NORMAL
                _draw(stdscr, row + _ch.BODY_TOP, 0, line[:w - 1].ljust(w - 1), attr)

        # v0.16.3 — a transient message when there is one, otherwise the
        # shared key line. The count belongs in the banner: it is context.
        # v0.39.0 — the message on the context line, in its tone; it used to
        # replace the key banner, which nothing covers since 0.16.3.
        _draw_footer(stdscr, t, _EMAIL_KEYS, has_color, context=f"  {status}" if status else "")
        status = ""

        stdscr.refresh()
        ch_i = _read_key(stdscr)
        if ch_i in (ord("h"), ord("H")):       # v0.45.0 (B-059) — this screen's help
            from bob.tui import _help
            _help.show(stdscr, _curses, t, has_color, 'cron_emails')
            continue

        if ch_i == 27:
            return None
        elif ch_i in (_curses.KEY_UP, ord("k")):
            if cursor > 0:
                cursor -= 1
            if cursor < scroll:
                scroll = cursor
        elif ch_i in (_curses.KEY_DOWN, ord("j")):
            if cursor < n - 1:
                cursor += 1
            if cursor >= scroll + body_h:
                scroll = cursor - body_h + 1
        elif ch_i in (_curses.KEY_PPAGE, _curses.KEY_NPAGE, ord("g"), ord("G")):
            # v0.16.3 — the footer advertises PgUp/PgDn and g/G on every list,
            # so every list must honour them. A hint for a key that does
            # nothing is the defect this release exists to close.
            if ch_i in (ord("g"), ord("G")):
                cursor = 0 if ch_i == ord("g") else max(0, n - 1)
            else:
                step = body_h if ch_i == _curses.KEY_NPAGE else -body_h
                cursor = max(0, min(n - 1, cursor + step))
            scroll = max(0, min(cursor, max(0, n - body_h)))
        elif ch_i == ord(" "):
            if 0 <= cursor < n:
                addr = saved[cursor]
                if addr in selected:
                    selected.discard(addr)
                else:
                    selected.add(addr)
        elif ch_i in (ord("n"), ord("N")):
            stdscr.erase()
            h, w = stdscr.getmaxyx()
            _chrome.draw_header(stdscr, _curses, f"  {t('cron_ui.add_email_title')}", has_color)
            _draw_footer(stdscr, t, _INPUT_KEYS, has_color)
            raw = _curses_readline(stdscr, t, _INPUT_KEYS, t("cron_ui.field_email"))
            if raw and _EMAIL_RE.match(raw.strip()):
                addr = raw.strip()
                if addr not in saved:
                    store.add(addr)
                    saved.append(addr)
                selected.add(addr)
                status = f"✔ {t('cron_ui.email_added', email=addr)}"
            elif raw:
                status = f"✖ {t('cron_ui.email_invalid')}"
        elif ch_i in (ord("e"), ord("E")) and 0 <= cursor < n:
            from bob import mail_probe
            ok, said = mail_probe.from_screen(stdscr, t, saved[cursor], "cron")
            status = _chrome.done(said) if ok else _chrome.refused(said) if said else ""
        elif ch_i in (_curses.KEY_ENTER, 10, 13):
            return ",".join(sorted(selected))


def _curses_email_store_sub(stdscr, t) -> None:
    """Address book management sub-screen (add / delete emails)."""
    import curses as _curses
    from bob.config import EmailStore

    has_color = _curses.has_colors()
    cursor = 0
    scroll = 0
    marked: set[int] = set()
    status = ""

    while True:
        store = EmailStore.load()
        emails = store.all()
        n = len(emails)
        if n == 0:
            cursor = 0
        elif cursor >= n:
            cursor = n - 1

        stdscr.erase()
        h, w = stdscr.getmaxyx()
        from bob.tui import _chrome as _ch
        store_keys = _with_unmark(_STORE_KEYS, len(marked))   # v0.39.0 — u announced when it acts
        body_h = max(1, h - _ch.BODY_TOP - _ch.chrome_height(t, store_keys, w))

        n_sel = len(marked)
        if n_sel:
            hdr = f"  {t('cron_ui.address_book')}    " + t("tui.email_selected", count=n_sel)
        else:
            hdr = f"  {t('cron_ui.address_book')}    " + t("tui.email_count", count=n)
        _chrome.draw_header(stdscr, _curses, hdr, has_color)

        if not emails:
            _draw(stdscr, 2, 2, t("manage_cron.email_store_empty"))
            _draw(stdscr, 4, 2, "n: " + t("manage_cron.email_store_ex_add"))
        else:
            # v0.43.0 (user, 23 November 2026) — beside each address, when and
            # by whom it was added, in a column (bob/journals.address_origin).
            from bob import _names
            from bob import journals as _J
            from bob.tui import fixlog as _fl
            _book_journal = _J.load("cron")
            _addr_w = max((len(a) for a in emails), default=0)
            for row in range(body_h):
                idx = scroll + row
                if idx >= n:
                    break
                addr = emails[idx]
                _is_marked = idx in marked
                mark = "✔ " if _is_marked else "  "
                # v0.39.0 (user, 19 November 2026) — numbered, as the notes
                # are, so that d can take numbers.
                line = (f"  {mark}{idx + 1:>{len(str(n))}}. {addr:<{_addr_w}}   "
                        f"{_J.address_origin(addr, t, _book_journal)}")
                is_cur = (idx == cursor)
                if is_cur:
                    attr = (_curses.color_pair(1) | _curses.A_BOLD) if has_color else _curses.A_REVERSE
                elif _is_marked:
                    attr = marked_attr(_curses, has_color)
                else:
                    attr = _curses.A_NORMAL
                if is_cur:
                    _draw(stdscr, row + _ch.BODY_TOP, 0, _names.plain(line)[:w - 1].ljust(w - 1), attr)
                else:
                    _fl.put_marked(stdscr, _curses, row + _ch.BODY_TOP, 0, line, attr, has_color, w)

        # v0.39.0 — on the context line, in its tone (it replaced the banner).
        _draw_footer(stdscr, t, store_keys, has_color, context=f"  {status}" if status else "")
        status = ""

        stdscr.refresh()
        ch_i = _read_key(stdscr)
        if ch_i in (ord("h"), ord("H")):       # v0.45.0 (B-059) — this screen's help
            from bob.tui import _help
            _help.show(stdscr, _curses, t, has_color, 'cron_address_book')
            continue

        if ch_i in (27, ):
            return
        elif ch_i in (_curses.KEY_UP, ord("k")):
            if cursor > 0:
                cursor -= 1
            if cursor < scroll:
                scroll = cursor
        elif ch_i in (_curses.KEY_DOWN, ord("j")):
            if cursor < n - 1:
                cursor += 1
            if cursor >= scroll + body_h:
                scroll = cursor - body_h + 1
        elif ch_i in (_curses.KEY_PPAGE, _curses.KEY_NPAGE, ord("g"), ord("G")):
            # v0.16.3 — the footer advertises PgUp/PgDn and g/G on every list,
            # so every list must honour them. A hint for a key that does
            # nothing is the defect this release exists to close.
            if ch_i in (ord("g"), ord("G")):
                cursor = 0 if ch_i == ord("g") else max(0, n - 1)
            else:
                step = body_h if ch_i == _curses.KEY_NPAGE else -body_h
                cursor = max(0, min(n - 1, cursor + step))
            scroll = max(0, min(cursor, max(0, n - body_h)))
        elif ch_i == ord(" "):
            if 0 <= cursor < n:
                if cursor in marked:
                    marked.discard(cursor)
                else:
                    marked.add(cursor)
        elif ch_i in (ord("a"), ord("A")):
            marked = set(range(n))
        elif ch_i in (ord("u"), ord("U")) and marked:
            marked.clear()
        elif ch_i in (ord("e"), ord("E")) and 0 <= cursor < n:
            from bob import mail_probe
            ok, said = mail_probe.from_screen(stdscr, t, emails[cursor], "cron")
            status = _chrome.done(said) if ok else _chrome.refused(said) if said else ""
        elif ch_i in (ord("d"), ord("D")) and n:
            # v0.39.0 (user, 19 November 2026) — the addresses are deleted by
            # their numbers, as the notes are (bob/selection.py: 3, 1,3, 2-5,
            # all); the prompt starts with the marked numbers, else the one
            # under the cursor, so d then Enter does what d did. Then the
            # confirmation every deletion asks — the address book asked none.
            preset = ",".join(str(i + 1) for i in sorted(marked)) if marked else str(cursor + 1)
            raw = _curses_readline(stdscr, t, _INPUT_KEYS, t("cron_ui.delete_prompt_select"), default=preset)
            targets = []
            if raw is None:
                status = _chrome.info(t("tui.cancelled"))
            else:
                from bob.selection import SelectionError, parse_selection
                try:
                    targets = [i - 1 for i in parse_selection(raw, range(1, n + 1))]
                except SelectionError as exc:
                    status = _chrome.refused(t("selection." + exc.kind, **exc.vars))
            if targets:
                names = ", ".join(emails[i] for i in targets if 0 <= i < len(emails))
                _names_w = max(12, w - len(t("tui.confirm_suffix")) - 14)
                if not _chrome.ask_confirm(stdscr, _curses, t,
                                           t("tui.confirm_delete", names=names[:_names_w])):
                    status = _chrome.info(t("tui.cancelled"))
                    targets = []
            if targets:
                for idx in sorted(targets, reverse=True):
                    if 0 <= idx < len(emails):
                        store.remove(emails[idx])
                status = f"✔ {t('cron_ui.emails_deleted', count=len(targets))}"
                marked.clear()
                cursor = max(0, cursor - len([i for i in targets if i <= cursor]))
        elif ch_i in (ord("n"), ord("N")):
            stdscr.erase()
            h, w = stdscr.getmaxyx()
            _chrome.draw_header(stdscr, _curses, f"  {t('cron_ui.add_email_title')}", has_color)
            _draw(stdscr, 2, 2, t("manage_cron.email_store_enter"))
            # This screen drew no key hints at all — it asks for input and
            # offered no visible way to leave it.
            _draw_footer(stdscr, t, _INPUT_KEYS, has_color)
            raw = _curses_readline(stdscr, t, _INPUT_KEYS, t("cron_ui.field_email"))
            if raw and _EMAIL_RE.match(raw.strip()):
                store.add(raw.strip())
                status = f"✔ {t('manage_cron.email_store_added', email=raw.strip())}"
            elif raw:
                status = f"✖ {t('manage_cron.email_store_invalid_email')}"


# ---------------------------------------------------------------------------
# Edit sub-screen (schedule or email choice)
# ---------------------------------------------------------------------------

def _curses_move_to_timer(stdscr, entry, t) -> bool:
    """v0.53.0 — what moving *entry* does, shown, then asked (y moves it, any
    other key steps back); root moves it. True when it moved."""
    import curses as _curses
    stdscr.erase()
    _chrome.draw_header(stdscr, _curses, f"  {t('cron_ui.edit', name=entry.name)}", _curses.has_colors())
    import textwrap
    width = max(20, stdscr.getmaxyx()[1] - 4)
    for row, line in enumerate(textwrap.wrap(_timer.move_text(entry, t), width)):
        _draw(stdscr, 2 + row, 2, line)
    if not _chrome.ask_confirm(stdscr, _curses, t, t("manage_cron.to_timer_question", name=entry.name)):
        return False
    err = to_timer(entry.key)
    slug = entry.crontab_slug or entry.cron_path.name[len("bob-"):]
    if err:
        _curses_status_flash(stdscr, t, f"✖ {t('manage_cron.to_timer_failed', name=entry.name, error=err)}")
        return False
    _curses_status_flash(stdscr, t, f"✔ {t('manage_cron.to_timer_done', name=entry.name, unit=f'{_timer.PREFIX}{slug}.timer')}")
    return True


def _curses_edit_sub(stdscr, entry, config, t) -> None:
    """Sub-screen: choose to edit schedule or notification email for *entry*."""
    import curses as _curses
    has_color = _curses.has_colors()
    options = [t("manage_cron.edit_schedule_option"), t("manage_cron.edit_email_option")]
    # v0.53.0 (B-055 block B; the user's choice, 14 December 2026) — a cron
    # job on a systemd host can move to a timer, when asked.
    if _timer.movable(entry):
        options.append(t("manage_cron.to_timer_option"))
    last = len(options) - 1
    digits = tuple(ord(str(i + 1)) for i in range(len(options)))
    sel = 0

    while True:
        stdscr.erase()
        h, w = stdscr.getmaxyx()
        hdr = f"  {t('cron_ui.edit', name=entry.name)}"
        _chrome.draw_header(stdscr, _curses, hdr, has_color)
        for i, opt in enumerate(options):
            is_cur = (i == sel)
            attr = (_curses.color_pair(1) | _curses.A_BOLD) if (is_cur and has_color) else (
                _curses.A_REVERSE if is_cur else _curses.A_NORMAL)
            _draw(stdscr, 2 + i, 2, f"  {i + 1}. {opt}  "[:w - 3], attr)
        # v0.39.0 — it announced Enter and Esc and also took the arrows, jk,
        # PgUp/PgDn, g/G and the digits.
        _draw_footer(stdscr, t, _menu_keys(len(options)), has_color)
        stdscr.refresh()
        ch_i = _read_key(stdscr)
        if ch_i in (ord("h"), ord("H")):       # v0.45.0 (B-059) — this screen's help
            from bob.tui import _help
            _help.show(stdscr, _curses, t, has_color, 'cron_edit')
            continue

        if ch_i == 27:
            return
        elif ch_i in (_curses.KEY_UP, ord("k")):
            sel = max(0, sel - 1)
        elif ch_i in (_curses.KEY_DOWN, ord("j")):
            sel = min(last, sel + 1)
        elif ch_i in (_curses.KEY_PPAGE, _curses.KEY_NPAGE, ord("g"), ord("G")):
            # Short menu: a page and an edge are the same move.
            sel = 0 if ch_i in (_curses.KEY_PPAGE, ord("g")) else last
        elif ch_i in (_curses.KEY_ENTER, 10, 13) + digits:
            # v0.39.0 — a digit picks its entry wherever the cursor is: "2"
            # did nothing unless the cursor was already on entry 2.
            chosen = ch_i - ord("1") if ch_i in digits else sel
            if chosen == 2:
                if _curses_move_to_timer(stdscr, entry, t):
                    return              # it is a timer now: the list reads it again
                continue
            if chosen == 0:
                new_expr = _curses_schedule_wizard(stdscr, entry, config, t)
                if new_expr:
                    err = _apply_cron_schedule(entry, new_expr)
                    if err:
                        _curses_status_flash(stdscr, t, f"✖ {err}")
            else:
                new_email = _curses_email_list_sub(stdscr, entry.email, t)
                if new_email is not None:
                    _apply_cron_email_str(entry, new_email)
            # continue → back to the 1/2 choice menu; Esc from that menu returns to main list


# ---------------------------------------------------------------------------
# Curses install wizard
# ---------------------------------------------------------------------------

def _curses_choice_screen(stdscr, t, title: str, prompt: str, options: "list[str]",
                          selected: int, hint: str = "", topic: str = "cron_choice") -> "int | None":
    """One curses screen, one closed question. Returns index, or None on Esc.

    Same key contract as the schedule wizard's step 1: arrows or vi keys to
    move, Enter or a digit to pick, Esc to step back, q to quit outright.
    """
    import curses as _curses
    has_color = _curses.has_colors()
    sel = selected
    while True:
        stdscr.erase()
        h, w = stdscr.getmaxyx()
        _chrome.draw_header(stdscr, _curses, f"  {title}", has_color)
        _draw(stdscr, 2, 2, prompt[:w - 3])
        for i, opt in enumerate(options):
            is_cur = (i == sel)
            attr = (_curses.color_pair(1) | _curses.A_BOLD) if (is_cur and has_color) else (_curses.A_REVERSE if is_cur else _curses.A_NORMAL)
            _draw(stdscr, 4 + i, 2, f"  {i + 1}. {opt}  "[:w - 3], attr)
        # v0.55.0 (B-104) — the hint informs: cyan, as every line that informs
        # (CONVENTIONS.md); it was drawn in the screen's plain white.
        info = _curses.color_pair(CONTEXT_INFO) if has_color else _curses.A_NORMAL
        # v0.55.0 (B-104) — wrapped, never cut: on 80 columns the end of a
        # sentence was lost (the cron profile step's, 85 columns in English,
        # 102 in French); it stops above the context line, the keys untouched.
        import textwrap
        below = _chrome.context_row(t, _menu_keys(len(options)), h, w)
        rows = [piece for line in hint.splitlines()               # v0.54.0 — one row per line
                for piece in (textwrap.wrap(line, max(1, w - 3)) or [""])]
        for i, line in enumerate(rows):
            if 5 + len(options) + i >= below:
                break
            _draw(stdscr, 5 + len(options) + i, 2, line, info)
        _draw_footer(stdscr, t, _menu_keys(len(options)), has_color)
        stdscr.refresh()
        ch_i = _read_key(stdscr)
        if ch_i in (ord("h"), ord("H")):       # v0.45.0 (B-059) — this screen's help
            from bob.tui import _help
            _help.show(stdscr, _curses, t, has_color, topic)    # v0.50.0 — the caller's screen
            continue
        _keys.root_pressed(ch_i, _menu_keys(len(options)))    # v0.46.0 — r, when the menu offers it
        if ch_i == 27:
            return None
        if ch_i in (_curses.KEY_UP, ord("k")):
            sel = max(0, sel - 1)
        elif ch_i in (_curses.KEY_DOWN, ord("j")):
            sel = min(len(options) - 1, sel + 1)
        elif ch_i in (_curses.KEY_PPAGE, _curses.KEY_NPAGE, ord("g"), ord("G")):
            # Short menu: a page and an edge are the same move.
            sel = 0 if ch_i in (_curses.KEY_PPAGE, ord("g")) else len(options) - 1
        elif ch_i in (10, 13, _curses.KEY_ENTER):
            return sel
        elif ord("1") <= ch_i <= ord("9"):
            idx = ch_i - ord("1")
            if idx < len(options):
                return idx


def _run_install_cron_curses(stdscr, user_config, config, t) -> int:
    """One new scheduled audit, from --manage-cron's list (``n``) or from
    ``--install-cron``, which opens that list on it.

    v0.44.0 (B-051, decided with the user on 27 November 2026) — --install-cron
    is merged into --manage-cron: the list of jobs is the landing screen now,
    and this wizard makes one job per call. Esc on the first step and a
    success both return to the list."""
    import curses as _curses

    try:
        _init_colors_cron()
    except _curses.error:
        pass
    has_color = _curses.has_colors()

    log_dir_str = user_config.get("log_dir")
    if not log_dir_str:
        # curses: plain text — an ANSI escape would print as garbage here.
        _curses_status_flash(stdscr, t,
                             f"✖ {t('install_cron.no_log_dir', cmd=with_privilege('sudo bob -d'))}")
        return 1

    # State machine constants
    # v0.16.1: STEP_PROFILE/LANG/NETWORK pin what the scheduled audit runs.
    (STEP_NAME, STEP_SCHEDULE, STEP_EMAIL,
     STEP_PROFILE, STEP_LANG, STEP_NETWORK,
     STEP_OVERWRITE, STEP_WRITE) = range(8)
    from bob.cron._options import (
        CRON_LANGS, CRON_PROFILES, build_audit_options, default_dimensions,
    )

    existing_names = [e.name for e in list_installed_crons()]
    suggestion = suggest_name(existing_names)
    head = "  bob --manage-cron    " + t("install_cron.new_title")
    step = STEP_NAME
    raw_name = ""
    slug = ""
    schedule_expr = ""
    notify_email = ""
    sel_profile, sel_lang, sel_offline = default_dimensions(config, user_config)
    audit_options = ""

    # Inner state machine
    while True:
        if step == STEP_NAME:
            stdscr.erase()
            h, w = stdscr.getmaxyx()
            _chrome.draw_header(stdscr, _curses, head, has_color)
            _draw(stdscr, 2, 2, t("install_cron.prompt_name", suggestion=suggestion))
            entered = _curses_readline(stdscr, t, _INPUT_KEYS, t("cron_ui.field_name"), default=raw_name or suggestion)
            if entered is None:       # Esc → back to the list (v0.44.0)
                return 0
            raw_name = entered if entered else (raw_name or suggestion)
            slug = make_slug(raw_name)
            if not slug:
                _curses_status_flash(stdscr, t, f"✖ {t('install_cron.invalid_name')}")
                continue
            step = STEP_SCHEDULE

        elif step == STEP_SCHEDULE:
            result = _curses_schedule_wizard(
                stdscr, _WizardEntry(raw_name), config, t, title_prefix=t("cron_ui.install_cron")
            )
            if result is None:        # Esc → back to name
                step = STEP_NAME
                continue
            schedule_expr = result
            step = STEP_EMAIL

        elif step == STEP_EMAIL:
            result = _curses_email_list_sub(stdscr, notify_email, t)
            if result is None:        # Esc → back to schedule
                step = STEP_SCHEDULE
                continue
            notify_email = result
            # v0.17.0: the MTA notice moved to the end of the wizard —
            # see describe_reporting.
            step = STEP_PROFILE

        elif step == STEP_PROFILE:
            idx = _curses_choice_screen(
                stdscr, t, "bob --manage-cron", t("install_cron.prompt_profile"),
                [t(f"install_cron.profile.{p}") for p in CRON_PROFILES],
                CRON_PROFILES.index(sel_profile),
                hint=t("install_cron.profile_hint"),
            )
            if idx is None:       # Esc → back to email
                step = STEP_EMAIL
                continue
            sel_profile = CRON_PROFILES[idx]
            step = STEP_LANG

        elif step == STEP_LANG:
            idx = _curses_choice_screen(
                stdscr, t, "bob --manage-cron", t("install_cron.prompt_lang"),
                [t(f"install_cron.lang.{lang}") for lang in CRON_LANGS],
                CRON_LANGS.index(sel_lang),
                hint=t("install_cron.lang_hint"),
            )
            if idx is None:       # Esc → back to profile
                step = STEP_PROFILE
                continue
            sel_lang = CRON_LANGS[idx]
            step = STEP_NETWORK

        elif step == STEP_NETWORK:
            idx = _curses_choice_screen(
                stdscr, t, "bob --manage-cron", t("install_cron.prompt_network"),
                [t("install_cron.network_online"), t("install_cron.network_offline")],
                1 if sel_offline else 0,
            )
            if idx is None:       # Esc → back to language
                step = STEP_LANG
                continue
            sel_offline = (idx == 1)
            audit_options = build_audit_options(sel_profile, sel_lang, sel_offline)
            # Both dimensions that decide whether anyone hears from this
            # job — the address and the network stance — are settled by
            # now, so the verdict is given once, here, rather than guessed
            # at the email step.
            _glyph, _key, _kw = describe_reporting(
                [e for e in notify_email.split(",") if e.strip()], sel_offline,
            )
            _curses_status_flash(stdscr, t, t(
                "install_cron.audit_command",
                command=_names.tone(f"bob --quiet --detailed {audit_options}", "verbatim"),
            ) + "\n\n" + f"{_glyph} {with_privilege(t(_key, **_kw))}")
            step = STEP_OVERWRITE

        elif step == STEP_OVERWRITE:
            # v0.26.0: a cron.d file, or a block of root's crontab.
            cron_path, _exists = cron_job_location(slug)
            if not _exists:
                step = STEP_WRITE
                continue
            # v0.16.3 — no q here: this confirmation is nested three
            # screens into the wizard, and one keystroke must not abandon
            # everything entered so far: a refusal steps back.
            # v0.39.0 (user, 19 November 2026) — asked on the context line
            # in the shared wording: y overwrites, any other key steps back
            # to the previous screen (it waited for y or Esc and ignored
            # every other key).
            stdscr.erase()
            _chrome.draw_header(stdscr, _curses, head, has_color)
            _draw(stdscr, 2, 2, t("install_cron.overwrite_exists", path=str(cron_path)))
            step = (STEP_WRITE if _chrome.ask_confirm(stdscr, _curses, t,
                                                      t("install_cron.overwrite_question"))
                    else STEP_NETWORK)
            continue

        elif step == STEP_WRITE:
            break   # exit inner loop → write files

    # ── Write files ──────────────────────────────────────────────────────
    # v0.46.0 (B-055 step 4, bloc B) — the script, the cron line and root's
    # log folder are written by root from this intention (bob/cron/_io.py).
    human = cron_to_human(schedule_expr, lang=config.lang)
    done = install_job(raw_name, notify_email, schedule_expr, audit_options)
    if "failed" in done:
        if done["error"] == "no_log_dir":
            _curses_status_flash(stdscr, t,
                                 f"✖ {t('install_cron.no_log_dir', cmd=with_privilege('sudo bob -d'))}")
        elif done["error"] == "no_scheduler":
            _curses_status_flash(stdscr, t, f"✖ {t('install_cron.no_scheduler')}")
        else:
            _curses_status_flash(stdscr, t, f"✖ {t('cron_ui.cannot_write', path=done['failed'], error=done['error'])}")
        return 1

    _done = f"✔ {t('install_cron.done_schedule', name=raw_name, schedule=human)}"
    from bob.cron._install import written_lines
    _done += "".join("\n" + line for line in written_lines(done, t))   # v0.53.0
    _bin, _bin_exists = resolve_audit_binary()
    if not _bin_exists:
        _done += f"\n\n⚠ {with_privilege(t('install_cron.bob_binary_missing', path=_bin))}"
    _done_and_account(stdscr, t, _done)
    return 0


def _done_and_account(stdscr, t, done: str) -> None:
    """v0.53.0 (B-055 step 5, block A) — the job written, then under which
    account it runs: said with it, or — the account missing and a command
    to make it — its own screen next (bob/cron/_account.py)."""
    from bob import team as _team
    offer = _account_offer()
    prefix = _team.run_prefix()
    if not offer.create or prefix is None:
        said = _account.lines(t, offer, prefix)
        done += "\n\n" + ("✔ " if offer.state.why == "ok" else "⚠ ") + said[0] \
            + "".join("\n" + x for x in said[1:])
    _curses_status_flash(stdscr, t, done)
    if offer.create and prefix is not None:
        _offer_account(stdscr, t, offer, prefix)


def _account_offer():
    """The offer, read from the host (a seam for the tests)."""
    from bob import audit_account
    return audit_account.offer()


def _offer_account(stdscr, t, offer, prefix: "list[str]") -> None:
    """The account bob-audit's commands, read then run after x and y,
    through the person's own sudo or doas; the account read again."""
    import curses as _curses
    from bob import audit_account
    from bob.tui import fixlog as _fl
    from bob.tui import switch
    has_color = _curses.has_colors()
    title = "  bob --install-cron    "
    width = stdscr.getmaxyx()[1]
    how = t("account_new.run_how", tool=prefix[0]) if prefix else t("account_new.run_how_root")
    said = _account.lines(t, offer, prefix)
    body = [("  " + said[0], "warn"), ("  " + how, "info")] + [
        ("  " + x, "verbatim" if x.startswith("    ") else "info") for x in said[1:]]
    if _fl._read(stdscr, _curses, t, title, _fl._wrap(body, width), _ACCOUNT_KEYS, has_color,
                 topic="cron_account") != _keys.RUN:
        return
    steps = list(offer.create) + list(offer.copy)
    if not _chrome.ask_confirm(stdscr, _curses, t,
                               t("install_cron.account.run_confirm", account=audit_account.NAME, count=len(steps))):
        return
    ran = _account.run(steps, prefix, lambda argv: switch.run_command(stdscr, argv)[0])
    done = _account.after(t, ran, prefix, audit_account.state())
    lines = [("  " + x, "body") for x in done]
    _fl._read(stdscr, _curses, t, title, _fl._wrap(lines, stdscr.getmaxyx()[1]), _ACCOUNT_DONE_KEYS, has_color,
              topic="cron_account")


# ---------------------------------------------------------------------------
# Curses management TUI
# ---------------------------------------------------------------------------

#: Width of the name column: ``mark(2) + name.ljust(40) + " "`` → the schedule
#: (and any continuation line) begins at this column. v0.44.0 (the user,
#: 27 November 2026): doubled from 20 — names were cut short by the eye, and a
#: longer one pushed its schedule and addresses out of their columns.
_CRON_NAME_W = 40
_CRON_SCHED_COL = 2 + _CRON_NAME_W + 1
#: The room the schedule keeps on a narrow terminal: below 80 columns the
#: name column gives way (down to its old 20), never the schedule.
_CRON_SCHED_MIN = 36


def _cron_name_w(width: int) -> int:
    """The name column at terminal *width*: 40 from 80 columns up."""
    return max(20, min(_CRON_NAME_W, width - 1 - 3 - _CRON_SCHED_MIN))


def _cron_sched_col(width: int) -> int:
    """Where the schedule starts at terminal *width*."""
    return 2 + _cron_name_w(width) + 1


def _cron_render_lines(rows, width: int, origins: "list[str] | None" = None) -> "list[tuple[str, int]]":
    """Lay out the --manage-cron list at terminal *width*.

    ``rows`` is ``[(name, body, emails, is_marked)]`` where ``body`` is the
    human schedule plus any ``[legacy]`` tag. Returns the flat list of physical
    display lines as ``(text, entry_index)`` — a job's own lines carry its
    index, and a **separator** drawn between jobs carries ``-1`` (so the caller
    dims it and never lands the cursor on it).

    Layout — every column holds (CONVENTIONS.md, "Columns line up"):
      * the schedule always starts at one column — :data:`_CRON_SCHED_COL`
        from 80 columns up, nearer on a narrower terminal (the name column
        gives way, the schedule keeps 36 columns). A name longer
        than its column takes a line of its own (wrapped, never cut) and the
        schedule starts in its column on the line below: a long name never
        pushes the columns after it (v0.44.0, the user, 27 November 2026);
      * a job whose ``schedule … addresses`` fits stays on **one line**, its
        addresses in one column across those jobs — measured on the jobs that
        still fit once padded to it, so one month-long day list cannot drag
        every short job onto two lines, and a padded job never overruns;
      * a job too wide to fit **wraps** — its schedule under the schedule
        column, its addresses on the next line, in the address column when
        they fit there, else under the schedule.

    Everything adapts to ``width``, so shrinking the terminal reflows.
    """
    import textwrap

    room = width - 1
    name_w, sched_col = _cron_name_w(width), _cron_sched_col(width)

    def tail(body: str, emails: str, body_w: int) -> int:
        return sched_col + (body_w + 3 + len(emails) if emails else len(body))

    # The jobs that fit on one line, and the address column they share: a job
    # that no longer fits once padded to the column leaves it, and the column
    # is measured again on the others.
    fitting = {i for i, (_n, body, emails, _m) in enumerate(rows)
               if tail(body, emails, len(body)) <= room}
    while True:
        body_w = max((len(rows[i][1]) for i in fitting if rows[i][2]), default=0)
        keep = {i for i in fitting if tail(rows[i][1], rows[i][2], max(body_w, len(rows[i][1]))) <= room}
        if keep == fitting:
            break
        fitting = keep
    separator = "  " + "─" * max(4, width - 4)
    indent = " " * sched_col
    # An address is never cut in two: a line breaks between words only.
    wrap = textwrap.TextWrapper(break_long_words=False, break_on_hyphens=False)

    display: list[tuple[str, int]] = []
    for idx, (name, body, emails, is_marked) in enumerate(rows):
        if idx > 0:
            display.append((separator, -1))
        mark = "✔ " if is_marked else "  "
        if len(name) > name_w:
            for k, piece in enumerate(textwrap.wrap(name, max(8, room - 4)) or [name]):
                display.append(((mark if k == 0 else "    ") + piece, idx))
            head = indent
        else:
            head = f"{mark}{name:<{name_w}} "
        sep = "   " if emails else ""
        if idx in fitting:
            display.append((f"{head}{body.ljust(body_w)}{sep}{emails}" if emails else f"{head}{body}", idx))
        else:
            # Too wide padded: the schedule wraps under its column, and the
            # addresses take the next line — in the address column when they
            # fit there, else under the schedule. Never at a column of their
            # own (v0.44.0, the user: every column holds).
            wrap.width = max(8, room - sched_col)
            segs = wrap.wrap(body) or [""]
            display.append((f"{head}{segs[0]}", idx))
            for seg in segs[1:]:
                display.append((f"{indent}{seg}", idx))
            if emails:
                addr_col = sched_col + body_w + 3
                if body_w and addr_col + len(emails) <= room:
                    display.append((" " * addr_col + emails, idx))
                else:
                    for seg in wrap.wrap(emails) or [emails]:
                        display.append((f"{indent}{seg}", idx))
        if origins:
            display.append((f"{indent}{origins[idx]}", idx))
    return display


def _create_here(stdscr, config, t) -> str:
    """v0.44.0 (B-051) — a new scheduled audit, from the list it joins. Refused,
    and said, where the host has neither /etc/cron.d nor a crontab: what
    --install-cron itself refuses before its first question."""
    from bob.cron import CRON_DIR, use_crontab
    if not CRON_DIR.is_dir() and not use_crontab() and not _timer.available():
        return _chrome.refused(with_privilege(t("install_cron.no_cron_d", path=str(CRON_DIR))))
    from bob.config import UserConfig
    _run_install_cron_curses(stdscr, UserConfig.load(), config, t)
    return ""


def _run_manage_cron_curses(stdscr, config, t, start_create: bool = False) -> int:
    """Curses TUI for --manage-cron; with *start_create* (--install-cron), a
    new job is begun before the list is shown (v0.44.0, B-051)."""
    import curses as _curses
    from bob import _names
    from bob.tui import fixlog as _fl

    try:
        _init_colors_cron()
        has_color = _curses.has_colors()
    except _curses.error:
        has_color = False

    _curses.curs_set(0)
    cursor = 0
    scroll = 0
    status = ""
    confirm_delete = False
    pending_delete: list = []
    marked: set = set()   # set of cron_path strings for selected entries
    if start_create:
        status = _create_here(stdscr, config, t)

    while True:
        stdscr.erase()
        h, w = stdscr.getmaxyx()
        from bob.tui import _chrome as _ch
        # Sized for the widest the banner ever gets on this screen — with
        # `u unmark all` present. Sizing it for the current selection would
        # make the list change height the moment an entry is marked.
        # v0.43.0 (user, 23 November 2026) — an empty line between the top
        # banner and the first job: one row fewer for the list.
        body_h = max(1, h - _ch.BODY_TOP - _ch.chrome_height(t, _with_unmark(_MANAGE_KEYS, 1), w))

        crons = list_installed_crons()
        lang = config.lang
        n = len(crons)
        if n == 0:
            cursor = 0
        elif cursor >= n:
            cursor = n - 1

        # Remove stale marked paths after a deletion
        valid_paths = {e.key for e in crons}
        marked &= valid_paths

        n_sel = len(marked)

        # ── Header ──────────────────────────────────────────────────────────
        if confirm_delete:
            header = f"  bob --manage-cron    {t('tui.confirm_below')}"
        elif n_sel:
            header = ("  bob --manage-cron    "
                      + t("tui.cron_selected", count=n_sel, total=n))
        else:
            header = ("  bob --manage-cron    "
                      + t("tui.cron_count", count=n))
        _chrome.draw_header(stdscr, _curses, header, has_color)

        # ── Body ─────────────────────────────────────────────────────────────
        if not crons:
            _draw(stdscr, 2, 2, t("manage_cron.no_crons_new"))
            _draw(stdscr, 4, 2, "m: " + t("manage_cron.prompt_ex_email_book"))
        else:
            # Lay the list out for this width (see _cron_render_lines): a flat
            # list of (text, entry_index) physical rows, jobs that fit on one
            # aligned line, wider ones wrapped, a dim separator (index -1)
            # between jobs. Scroll counts physical rows; the cursor counts jobs.
            rows = []
            from bob import journals as _J
            _cron_journal = _J.load("cron")
            for num, entry in enumerate(crons, 1):
                is_marked = entry.key in marked
                emails = (" ; ".join(a.strip() for a in entry.email.split(",") if a.strip())
                          if entry.email else "")
                human = cron_to_human(entry.schedule_expr, lang)
                tag = f"  [{t('manage_cron.legacy_tag')}]" if entry.legacy else ""
                tag += _account.as_root_tag(entry, t)   # v0.53.0
                tag += _timer.tag(entry, t)              # v0.53.0 — timer or cron
                # v0.39.0 (user, 19 November 2026) — numbered, so that d can
                # take numbers, as the notes and the address book do.
                rows.append((f"{num:>{len(str(n))}}. {entry.name}", f"{human}{tag}", emails, is_marked))
            # v0.43.0 (user, 23 November 2026) — under each job, when and by
            # whom it was created.
            origins = [_J.cron_origin(entry, t, _cron_journal) for entry in crons]
            display = _cron_render_lines(rows, w, origins)

            # Physical-row span of each job, to keep the whole cursor job visible.
            first = {}
            last = {}
            for prow, (_txt, eidx) in enumerate(display):
                if eidx >= 0:
                    first.setdefault(eidx, prow)
                    last[eidx] = prow
            if cursor in first:
                if first[cursor] < scroll:
                    scroll = first[cursor]
                elif last[cursor] >= scroll + body_h:
                    scroll = last[cursor] - body_h + 1
            scroll = max(0, min(scroll, max(0, len(display) - body_h)))

            for row in range(body_h):
                di = scroll + row
                if di >= len(display):
                    break
                text, eidx = display[di]
                if eidx < 0:                                    # separator
                    attr = _curses.A_DIM
                else:
                    entry = crons[eidx]
                    is_marked = entry.key in marked
                    if eidx == cursor and has_color:
                        attr = _curses.color_pair(1) | _curses.A_BOLD
                    elif eidx == cursor:
                        attr = _curses.A_REVERSE
                    elif is_marked:
                        attr = marked_attr(_curses, has_color)
                    elif entry.legacy and has_color:
                        attr = _curses.color_pair(4)
                    else:
                        attr = _curses.A_NORMAL
                if eidx == cursor:
                    _draw(stdscr, row + _ch.BODY_TOP, 0, _names.plain(text)[:w - 1].ljust(w - 1), attr)
                else:
                    # the creator's name in the accounts' colour (bob/_names.py)
                    _fl.put_marked(stdscr, _curses, row + _ch.BODY_TOP, 0, text, attr, has_color, w)

        # ── Footer ───────────────────────────────────────────────────────────
        # v0.16.3 — transient message, else the shared key line. The counts
        # moved to the banner; the confirm prompt keeps the footer because it
        # is a question, and its keys are the CONFIRM set.
        # v0.39.0 — the confirmation and the messages go on the context line,
        # in their tone, and the key banner stays under them: they replaced it.
        if confirm_delete:
            names = ", ".join(e.name for e in pending_delete)
            _suffix_w = len(t("tui.confirm_suffix")) + 14
            _draw_footer(stdscr, t, _chrome.CONFIRM_ACTIONS, has_color,
                         context=f"  {_chrome.confirm_text(t, t('tui.confirm_delete', names=names[:max(12, w - _suffix_w)]))}",
                         tone=_chrome.PROMPT)
        elif status:
            _draw_footer(stdscr, t, _manage_actions(n_sel), has_color, context=f"  {status}")
            status = ""
        else:
            # UNMARK slots in before the exit actions: q and l close the line
            # on every screen, and an action appearing after them reads as an
            # afterthought rather than part of the set.
            _draw_footer(stdscr, t, _manage_actions(n_sel), has_color)

        stdscr.refresh()

        ch = _read_key(stdscr)
        if not confirm_delete and ch in (ord("h"), ord("H")):       # v0.45.0 (B-059)
            from bob.tui import _help
            _help.show(stdscr, _curses, t, has_color, "cron_jobs")
            continue

        # ── Confirm-delete mode ──────────────────────────────────────────────
        if confirm_delete:
            if ch in (ord("y"), ord("Y")):
                for entry in pending_delete:
                    remove_job(entry.key)    # v0.46.0: the job and its script, by root
                if len(pending_delete) == 1:
                    status = f"✔ {t('manage_cron.deleted', name=pending_delete[0].name)}"
                else:
                    status = f"✔ {t('manage_cron.deleted_count', count=len(pending_delete))}"
                marked.clear()
            else:
                status = _chrome.info(t("tui.cancelled"))
            confirm_delete = False
            pending_delete = []
            continue

        # v0.44.0 (B-051) — F2-F5 and Ctrl+G open another wizard, from this
        # landing screen only (the user, 27 November 2026: not from the
        # screens below it, nor from a field being typed).
        hit, target = _keys.switch_request(_curses, ch)
        if hit:
            raise _keys.SwitchScreen(target)

        # v0.44.0 (user, 27 November 2026) — Esc on this landing screen opens
        # the menu of every wizard (bob --bob-tui); q still leaves BOB.
        if ch == 27:
            raise _keys.SwitchScreen("hub")

        # ── Navigation ───────────────────────────────────────────────────────
        # Cursor moves in entry units; scroll is recomputed at render time to
        # keep the (variable-height) cursor entry fully visible, so navigation
        # here only moves the cursor.
        if ch in (_curses.KEY_UP, ord("k"), ord("K")):
            if cursor > 0:
                cursor -= 1

        elif ch in (_curses.KEY_DOWN, ord("j"), ord("J")):
            if cursor < n - 1:
                cursor += 1
        elif ch in (_curses.KEY_PPAGE, _curses.KEY_NPAGE, ord("g"), ord("G")):
            # v0.16.3 — the footer advertises PgUp/PgDn and g/G on every list,
            # so every list must honour them. A hint for a key that does
            # nothing is the defect this release exists to close.
            if ch in (ord("g"), ord("G")):
                cursor = 0 if ch == ord("g") else max(0, n - 1)
            else:
                step = body_h if ch == _curses.KEY_NPAGE else -body_h
                cursor = max(0, min(n - 1, cursor + step))

        # ── Selection ────────────────────────────────────────────────────────
        elif ch == ord(" "):
            if crons and 0 <= cursor < n:
                key = crons[cursor].key
                if key in marked:
                    marked.discard(key)
                else:
                    marked.add(key)

        elif ch in (ord("a"), ord("A")):
            marked = {e.key for e in crons}

        elif ch in (ord("u"), ord("U")) and marked:
            marked.clear()

        # ── Actions ──────────────────────────────────────────────────────────
        elif ch in (_curses.KEY_ENTER, 10, 13):
            if crons and 0 <= cursor < n and not n_sel:
                _curses_edit_sub(stdscr, crons[cursor], config, t)

        elif ch in (ord("d"), ord("D")) and crons:
            # v0.39.0 (user, 19 November 2026) — the jobs are deleted by their
            # numbers, as the notes and the address book are (bob/selection.py);
            # the prompt starts with the marked numbers, else the one under the
            # cursor, so d then Enter does what d did. Then the confirmation.
            preset = (",".join(str(i + 1) for i, e in enumerate(crons) if e.key in marked)
                      if marked else str(cursor + 1))
            raw = _curses_readline(stdscr, t, _INPUT_KEYS, t("cron_ui.delete_prompt_jobs"), default=preset)
            if raw is None:
                status = _chrome.info(t("tui.cancelled"))
            else:
                from bob.selection import SelectionError, parse_selection
                try:
                    pending_delete = [crons[i - 1] for i in parse_selection(raw, range(1, n + 1))]
                    confirm_delete = True
                except SelectionError as exc:
                    status = _chrome.refused(t("selection." + exc.kind, **exc.vars))

        elif ch in (ord("n"), ord("N")):
            # v0.44.0 (B-051, user 27 November 2026) — --install-cron merged in.
            status = _create_here(stdscr, config, t)

        elif ch in (ord("m"), ord("M")):
            if not n_sel:
                _curses_email_store_sub(stdscr, t)

        elif ch in (ord("l"), ord("L")):        # landing: switch language
            _keys.toggle_language(config)

        elif ch in (ord("q"), ord("Q")):
            return 0

    return 0
