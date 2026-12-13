"""v0.44.0 (B-051) — from any wizard to any other, without leaving BOB.

Asked by the user (23 November 2026): "from any wizard, switch to any other
with shortcut keys". Decided with the user (27 November 2026):

- F2 ``--manage-logs``, F3 ``--manage-cron``, F4 ``--manage-team``, F5
  ``--explain``; Ctrl+G opens the menu of the four (see below). v0.45.0: five
  wizards, in the user's order — F2 ``--manage-team``, F3 ``--manage-cron``,
  F4 ``--manage-logs``, F5 ``--manage-config``, F6 ``--explain``. Measured by the
  user: all five reach curses in a local terminal, over ``ssh -t``, in tmux,
  and in tmux over ssh. v0.49.0 (B-063): F7, an audit run from BOB
  (bob/tui/audit.py); F7 measured in tmux. v0.51.0 (B-076): F8, the services
  (bob/tui/services.py).
- Switching *replaces* the current wizard: Esc then climbs back to the new
  wizard's landing screen, as it always does; to go back, switch again.
- (27 November 2026) ``bob --bob-tui`` is the menu of every wizard: arrows and
  Enter, the digits, or F2-F5. Ctrl+G opens it, and so does Esc on any
  wizard's landing screen, wherever the wizard was opened from — an exception
  to "Esc goes back one step", written down in CONVENTIONS.md. ``q`` on a
  landing screen still leaves BOB, and so does ``q`` in the menu, where Esc
  does nothing: quitting already had its key (the user, 27 November 2026).

Every wizard screen announces the keys through the exit groups of
``bob/tui/_keys.py``; :func:`bob.tui._keys.resolve` raises ``SwitchScreen``
from whatever depth the key is pressed, and :func:`run` — the one curses
session every wizard now runs in — opens the next. A wizard refused to this
session (``--manage-logs`` and ``--manage-cron`` need root, as their own
commands do; ``--manage-logs`` has nothing to show before a first audit) is
said on a screen of its own, and Esc returns to the wizard it was asked from.

Like every module under bob/tui, this one never imports curses at top level.
"""

from __future__ import annotations

import os  # tests patch switch.os.geteuid (os is one module); _quietly reads it
import sys

from bob.tui import _keys

#: The wizards, in the order of their keys (F2 to F5).
#: v0.45.0 (B-048, asked by the user, 29 November 2026) — bob --manage-config,
#: its own entry in the menu; and the menu in the user's order (the same day):
#: the team, the scheduled audits, the reports, the configuration files, the
#: findings explained — F2 to F6 following it (decided by the user: in 0.44.0
#: F2 was the reports, F4 the team).
#: v0.49.0 (B-063, decided with the user, 30 November 2026) — a sixth: an
#: audit run, read and its fixes applied, on F7 (F2 to F6 do not move).
#: v0.51.0 (B-076, decided with the user, 12 December 2026) — a seventh: the
#: services, on F8 (F2 to F7 do not move).
TARGETS = ("team", "cron", "logs", "config", "explain", "audit", "services")
_FKEY = {"team": "F2", "cron": "F3", "logs": "F4", "config": "F5", "explain": "F6", "audit": "F7",
         "services": "F8"}
_COMMAND = {"logs": "bob --manage-logs", "cron": "bob --manage-cron",
            "team": "bob --manage-team", "explain": "bob --explain", "config": "bob --manage-config",
            "audit": "bob --bob-tui=audit", "services": "bob --manage-services"}
#: As their own commands: these two pass the audit's root gate (bob/__main__.py).
NEEDS_ROOT = frozenset({"logs", "cron"})
#: v0.52.0 (decided with the user, 13 December 2026) — the menu on the left,
#: this host's summary on the right (bob/host_summary.py): Tab moves between
#: the two columns, the arrows move in the one that has the focus, r reads the
#: summary again. Too narrow for both, the summary goes under the menu.
_HUB_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.pick(len(TARGETS)), _keys.labelled(_keys.FOCUS, "summary"),
                                 _keys.REREAD, _keys.KEY_TABLE, _keys.HELP, _keys.SCREENS, _keys.LANG, _keys.QUIT)
_HUB_SUMMARY_KEYS = _keys.NAVIGATION + (_keys.pick(len(TARGETS)), _keys.labelled(_keys.FOCUS, "menu"),
                                         _keys.REREAD, _keys.KEY_TABLE, _keys.HELP, _keys.SCREENS, _keys.LANG,
                                         _keys.QUIT)
_SAID_KEYS = (_keys.HELP, _keys.BACK)
#: v0.45.0 (B-058) — the same screen, when the menu can be relaunched as root.
_SAID_ROOT_KEYS = (_keys.ROOT, _keys.HELP, _keys.BACK)


def relaunch(target: str, lang: "str | None" = None) -> "list[str] | None":
    """v0.45.0 (B-058) — the command ``r`` runs on the screen that says
    *target* needs root, or None when the host has neither sudo nor doas.

    Decided by the user (28 November 2026): the whole menu is relaunched as
    root, opened on *target*; ``bob`` is named, not the path of the running
    one — the command shown is the one run, and root takes its own PATH
    (root running the calling account's own copy would run code that account
    can change: the family 0.44.0 closed for plugins). The language is passed
    on: sudo resets the environment."""
    import shutil
    from bob._privilege import privilege_prefix
    prefix = privilege_prefix()
    if not shutil.which(prefix):
        return None
    if lang is None:
        from bob import i18n
        lang = i18n.current_lang()
    return [prefix, "bob", f"--bob-tui={target}", "--french" if lang == "fr" else "--english"]


#: v0.46.0 — off in the test suite (tests/conftest.py): whether sudo or doas
#: is on the machine running it must not change the screens a test sees.
OFFER_ROOT = True


class root_offer:
    """v0.46.0 (user, 4 December 2026) — ``with root_offer("team") as command``:
    while *target* runs without root (not root, not a split's child) on a host
    with sudo or doas, r relaunches the whole menu with it, opened on that
    wizard — the command of B-058's screen, which ``as`` gives (None when not
    offered). Reported by the user: --manage-team opened without sudo, a
    master's address could not be set and nothing offered r."""

    def __init__(self, target: str):
        self.target = target
        self.before = None

    def __enter__(self) -> "list[str] | None":
        from bob import _collector
        command = relaunch(self.target) if OFFER_ROOT and not _collector.privileged() else None
        self.before = _keys._ROOT_OFFER
        _keys._ROOT_OFFER = (self.target, command[0]) if command else None
        return command

    def __exit__(self, *exc) -> bool:
        _keys._ROOT_OFFER = self.before
        return False


def relaunched(stdscr, command: "list[str]", t, runner=None) -> "tuple[bool, str]":
    """r pressed in a wizard: the menu relaunched with root. ``(True, "")``
    once that menu was left — this session ends too, as on B-058's screen —
    else ``(False, status)``, what the command said. v0.46.0 (B-060,
    decided with the user, 4 December 2026) — asked first, the command in
    full: until then r ran it at once, unseen on the wizards' screens."""
    from bob.tui import _chrome
    if not _confirmed(stdscr, t, command):
        return False, _chrome.info(t("team_wizard.cancelled"))
    code, last = _as_root(stdscr, command, runner)
    if code == 0:
        return True, ""
    return False, _chrome.refused(t("switch.relaunch_ended", code=code) + (f" — {last}" if last else ""))


def _confirmed(stdscr, t, command: "list[str]") -> bool:
    """v0.46.0 (B-060) — the relaunch asked on the context row, the command
    written in full in the question: y runs it, any other key does not."""
    import curses
    from bob.tui import _chrome
    return _chrome.ask_confirm(stdscr, curses, t, t("switch.confirm_relaunch", command=" ".join(command)))


def _paused(command: "list[str]", text: "str | None" = None) -> None:
    """v0.46.0 (B-060, option chosen by the user, 4 December 2026) — on the
    terminal BOB hands over, one line first: BOB paused, the command, and
    that sudo or doas asks here for the password its rules require, if one
    is needed. The password stays theirs: BOB reads none (B-058, decided
    28 November 2026)."""
    from bob import i18n
    tool = command[0].rsplit("/", 1)[-1] if command else ""
    key = "switch.paused" if tool in ("sudo", "doas") else "switch.paused_root"
    # v0.47.0 (B-069) — a caller may say what the command will ask (ssh-keygen: a passphrase).
    text = text or i18n.t(key, command=" ".join(command), tool=tool)
    try:
        sys.stdout.write("\n" + text + "\n")
        sys.stdout.flush()
    except (OSError, ValueError):
        pass


def _as_root(stdscr, command: "list[str]", runner=None, paused: "str | None" = None,
             stdin: "bytes | None" = None) -> "tuple[int, str]":
    """Run *command* on the terminal, BOB's screen suspended: its exit code
    and the last line it wrote on stderr. sudo (or doas) asks for the password
    on the terminal itself — BOB reads and passes nothing. Ctrl+C reaches the
    command, not this session: ignored here while it runs, back to its default
    in the child (an ignored signal would be inherited through exec). *runner*
    is a seam for the tests. v0.50.0 (B-064) — *stdin*: what the command reads
    (busybox's ``chpasswd -e`` reads ``NAME:*``, never a password); sudo and
    doas still ask on the terminal, which they open themselves."""
    import curses
    import signal
    import subprocess
    from bob.output import sanitize
    fed = {"input": stdin} if stdin is not None else {}
    runner = runner or subprocess.run
    curses.def_prog_mode()
    curses.endwin()
    before = signal.signal(signal.SIGINT, signal.SIG_IGN)
    _paused(command, paused)
    try:
        done = runner(command, stderr=subprocess.PIPE, check=False,
                      preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL), **fed)
        code, err = done.returncode, done.stderr or b""
    except OSError as exc:
        code, err = 127, str(exc).encode()
    finally:
        signal.signal(signal.SIGINT, before)
        curses.reset_prog_mode()
    # Measured on the test Mint (28 November 2026): a refresh is needed to
    # leave curses' ended state — without it, curses.wrapper's own endwin()
    # failed ("endwin() returned ERR", exit 3); with the screen as it was, the
    # refusal flashed before BOB ended. After a clean end the screen is
    # emptied first; otherwise ``said`` redraws it.
    if code == 0:
        stdscr.erase()
    stdscr.refresh()
    lines = err.decode("utf-8", "replace").strip().splitlines()
    return code, sanitize(lines[-1]) if lines else ""


def run_command(stdscr, command: "list[str]", stdin: "bytes | None" = None) -> "tuple[int, str]":
    """A command that reads no terminal of its own (systemctl, gpasswd,
    useradd…): on BOB's screen when nothing will be asked (:func:`_quietly`),
    on the terminal otherwise (:func:`_as_root`) — sudo or doas then asks its
    password there. Never for a command that asks something itself (passwd,
    ssh-keygen), an editor, or BOB relaunched: those keep the terminal."""
    quiet = _quietly(stdscr, command, stdin)
    if quiet is not None:
        return quiet
    return _as_root(stdscr, command, **({"stdin": stdin} if stdin is not None else {}))


def _quietly(stdscr, command: "list[str]", stdin: "bytes | None" = None) -> "tuple[int, str] | None":
    """*command* run without leaving the screen, when nothing will be asked:
    as root, or through a sudo or doas that needs no password now — its exit
    code and the last line it wrote; None when it may ask (the terminal then).

    Asked by the user (12 December 2026): "a short black screen when a
    service starts — can it be avoided?", then "everywhere". The screen was
    left for every command, in case sudo asked. Measured the same day (Debian
    13, sudo 1.9.16): ``sudo -n -v`` ends 0 under a NOPASSWD rule for every
    command or with a password still remembered, 1 ("a password is
    required") otherwise, and asks nothing. Then ``sudo -n`` runs the
    command: should it ask after all, it refuses instead of waiting on a
    terminal it cannot see."""
    tool = command[0] if command else ""
    if tool in ("sudo", "doas"):
        probe = ["sudo", "-n", "-v"] if tool == "sudo" else ["doas", "-n", "true"]
        if _quiet_run(probe)[0] != 0:
            return None
        command = [tool, "-n"] + command[1:]
    elif os.geteuid() != 0:
        return None
    try:
        h, w = stdscr.getmaxyx()
        stdscr.move(h - 1, 0)
        stdscr.clrtoeol()
        stdscr.addnstr(h - 1, 0, "… " + " ".join(command), max(1, w - 1))
        stdscr.refresh()
    except Exception:                       # a screen too small to say it: run all the same
        pass
    return _quiet_run(command, stdin)


def _quiet_run(command: "list[str]", stdin: "bytes | None" = None) -> "tuple[int, str]":
    """*command* run with nothing written on the screen and nothing read from
    the terminal (*stdin*, or /dev/null): its exit code and the last line it
    wrote. A seam for the tests."""
    import signal
    import subprocess
    from bob.output import sanitize
    fed = {"input": stdin} if stdin is not None else {"stdin": subprocess.DEVNULL}
    # Ctrl+C reaches the command, not BOB (as in _as_root).
    previous = signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        done = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, **fed,
                              preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
        code, out = done.returncode, (done.stderr or b"") or (done.stdout or b"")
    except OSError as exc:
        code, out = 127, str(exc).encode()
    finally:
        signal.signal(signal.SIGINT, previous)
    said = out.decode("utf-8", "replace").strip().splitlines()
    return code, (sanitize(said[-1]) if said else "")


def refusal(target: str, user_config, t) -> "str | None":
    """Why *target* cannot open in this session, or None."""
    from bob._privilege import with_privilege
    if user_config is None:
        from bob.config import UserConfig
        user_config = UserConfig.load()
    from bob import _collector
    if target in NEEDS_ROOT and not _collector.privileged():     # v0.46.0: root, or a split's child
        return t("switch.needs_root", cmd=with_privilege("sudo " + _COMMAND[target]))
    if target == "logs" and not _logs_to_show(user_config):
        return t("manage_logs.no_dir", cmd=with_privilege("sudo bob -d"))
    return None


def _logs_to_show(user_config) -> bool:
    """What ``--manage-logs`` itself checks before opening its screen."""
    from bob import journals as _J
    return bool(user_config.get("log_dir") or _J.any_present())


def _cron_opened(stdscr, t) -> bool:
    """v0.46.0 — the jobs opened by root, their perimeter (config) asked by
    root once — from the switcher too, which opened them unasked since 0.44.0."""
    import curses

    from bob import _collector
    from bob.tui import _chrome
    said: "list[str]" = []
    if _collector.open_scope("cron", t, ask=lambda q: _chrome.ask_confirm(stdscr, curses, t, q), say=said.append):
        return True
    from bob.tui.cron import _curses_status_flash
    _curses_status_flash(stdscr, t, " ".join(s.strip() for s in said if s.strip()) or t("team_wizard.cancelled"))
    return False


def _launch(target: str, stdscr, user_config, config, t) -> int:
    if config is None:
        from bob.cli import AuditConfig
        config = AuditConfig()
    if target in ("install", "cron") and not _cron_opened(stdscr, t):
        return 0
    if target == "install":
        # --install-cron: --manage-cron's list, a new job begun (v0.44.0,
        # merged with the user's agreement on 27 November 2026).
        from bob.cron._install import _CronQuit
        from bob.tui.cron import _run_manage_cron_curses
        try:
            return _run_manage_cron_curses(stdscr, config, t, start_create=True)
        except _CronQuit:
            return 0
    if target == "logs":
        from bob import manage_logs
        if user_config is None:
            from bob.config import UserConfig
            user_config = UserConfig.load()
        return manage_logs._run_manage_logs_curses(stdscr, user_config, config, t)
    if target == "cron":
        from bob.cron._install import _CronQuit
        from bob.tui.cron import _run_manage_cron_curses
        try:
            return _run_manage_cron_curses(stdscr, config, t)
        except _CronQuit:
            return 0
    if target == "team":
        from bob.tui import team as team_tui
        return team_tui.run(stdscr, config, t)
    if target == "config":
        from bob.tui import config as config_tui
        return config_tui.run(stdscr, config, t)
    if target == "audit":
        from bob.tui import audit as audit_tui
        return audit_tui.run(stdscr, config, t)
    if target == "services":
        from bob.tui import services as services_tui
        return services_tui.run(stdscr, config, t)
    from bob import explain
    explain._explain_wizard(stdscr, explain._host_texts(t))
    return 0


def fresh(stdscr) -> bool:
    """Before each screen the switcher opens: the shared colours, and the
    terminal as a wizard expects to find it. Returns whether colour is on.

    Found by the user (27 November 2026): the menu, drawn first, came out in
    two greys — no wizard had set the colours yet (measured in a pty: no cyan
    background for its banner) — and switching left glitches behind, each
    wizard finding the screen as the last one had left it. So: the palette is
    initialised, the cursor hidden, the reads blocking, the keypad on, and the
    whole screen cleared (a full repaint, not a diff of the last frame)."""
    import curses
    from bob.tui import _palette
    try:
        curses.curs_set(0)
    except curses.error:
        pass
    for name, arg in (("nodelay", False), ("keypad", True)):
        call = getattr(stdscr, name, None)
        if call is not None:
            try:
                call(arg)
            except curses.error:
                pass
    clear = getattr(stdscr, "clear", None)
    if clear is not None:
        clear()
    return _palette.init_palette(curses)


def run(stdscr, first: str, user_config, config, t, launch=None, check_first: bool = False) -> int:
    """Run *first* — a wizard, or ``"hub"`` for the menu — then whatever a
    switch key, Ctrl+G or Esc on a landing screen asks for, until a wizard ends
    on its own (its landing screen's ``q``) or the menu is left. *launch* is a
    seam for the tests."""
    launch = launch or _launch
    current, came_from = first, None
    if check_first and first in TARGETS:
        # v0.45.0 (B-058) — ``--bob-tui=SCREEN`` opens on a wizard as the menu
        # would: its refusal said first, the menu behind it.
        why = refusal(first, user_config, t)
        if why:
            fresh(stdscr)
            ended = said(stdscr, t, first, why)
            if ended is not None:
                return ended
            current = "hub"
    while True:
        fresh(stdscr)
        try:
            if current == "hub":
                target = hub(stdscr, t, came_from, config)
                if target is None:
                    return 0                # the menu left: BOB ends
            else:
                return launch(current, stdscr, user_config, config, t)
        except _keys.SwitchScreen as asked:
            target = asked.target or "hub"  # Ctrl+G (None) and Esc on a landing: the menu
        if target != "hub":
            why = refusal(target, user_config, t)
            if why:
                ended = said(stdscr, t, target, why)
                if ended is not None:
                    return ended            # the menu relaunched as root was left: this one ends too
                continue                    # back to the wizard, or the menu, it was asked from
        if current != "hub":
            came_from = current
        current = target


def _entries(t, came_from: "str | None") -> "list[tuple[str, str]]":
    rows = []
    for i, target in enumerate(TARGETS, 1):
        here = "  ◂ " + t("switch.here") if target == came_from else ""
        rows.append((f"  {i}  {_FKEY[target]}  {t('switch.' + target)}{here}", "body"))
    return rows


def logo_rows(width: int) -> "list[tuple[str, str]]":
    """BOB's ASCII art, the audit banner's (bob/output.py), centred on *width*;
    [] when it does not fit (asked by the user, 29 November 2026)."""
    from bob.output import _build_logo
    art = [line.strip() for line in _build_logo().splitlines()]
    wide = max(len(line) for line in art)
    if width < wide + 4:
        return []
    return [((" " * ((width - len(line)) // 2) + line) if line else "", "logo") for line in art]


#: The summary's column: narrower than this, it goes under the menu.
SUMMARY_MIN_WIDTH = 34
_GAP = " │ "
#: v0.52.0 — the summary, read once a session (decided with the user): (rows, when).
_SUMMARY: "tuple[list[tuple[str, str]], str] | None" = None


def _summary_loading(stdscr, curses, t, has_color, title: str, logo, steps: "list[str]", current: int) -> None:
    """What is being read, each step drawn before it runs (as --manage-services)."""
    from bob.tui import fixlog as _fl
    body = list(logo) + [("", "body"), ("  " + t("host_summary.loading.head"), "info"), ("", "body")]
    for i, text in enumerate(steps):
        mark = "✔" if i < current else ("▸" if i == current else " ")
        body.append((f"  {mark} {text}", "body" if i <= current else "info"))
    _fl._draw(stdscr, curses, t, title, body, (), has_color, 0, None, "")


def read_summary(stdscr, curses, t, has_color, title: str, logo) -> "tuple[list[tuple[str, str]], str]":
    """This host's summary, read now behind its loading screen: (rows, when)."""
    from bob import host_summary as HS
    from bob.fixlog import clock
    host = HS.Host()
    steps = HS.step_texts(t, host)
    summary = HS.collect(host, step=lambda i: _summary_loading(stdscr, curses, t, has_color, title, logo, steps, i))
    return HS.lines(summary, t), clock(summary.at)


def _columns(w: int, left: "list[tuple[str, str]]") -> "tuple[int, int]":
    """(the menu's width, the summary's) — the summary's 0 when it does not fit."""
    left_w = max(len(text) for text, _k in left) + 2
    right_w = w - 1 - left_w - len(_GAP)
    return (left_w, right_w) if right_w >= SUMMARY_MIN_WIDTH else (w, 0)


def _put(stdscr, curses, row: int, col: int, text: str, width: int, attr: int) -> None:
    from bob import _names
    try:
        stdscr.addstr(row, col, _names.plain(text)[:width], attr)
    except curses.error:
        pass


def _draw_hub(stdscr, curses, t, title: str, top, left, right, keys, has_color: bool, left_w: int,
              cursor: "int | None", rcursor: "int | None", rscroll: int) -> int:
    """The menu, and the summary beside it from *rscroll*; returns the rows
    the summary has on screen."""
    from bob.tui import _chrome
    from bob.tui import fixlog as _fl
    from bob.tui._palette import SELECTION
    h, w = stdscr.getmaxyx()
    body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, keys, w))
    attrs = _fl._attrs(curses, has_color)
    selected = (curses.color_pair(SELECTION) | curses.A_BOLD) if has_color else curses.A_REVERSE
    stdscr.erase()
    _chrome.draw_header(stdscr, curses, title, has_color)
    for i, (text, kind) in enumerate(top[:body_h]):
        _put(stdscr, curses, _chrome.BODY_TOP + i, 0, text, w - 1, attrs.get(kind, curses.A_NORMAL))
    first = _chrome.BODY_TOP + len(top)
    room = max(1, body_h - len(top))
    right_w = w - 1 - left_w - len(_GAP)
    for i in range(room):
        if i < len(left):
            text, kind = left[i]
            on = i == cursor
            _put(stdscr, curses, first + i, 0, text.ljust(left_w) if on else text, left_w,
                 selected if on else attrs.get(kind, curses.A_NORMAL))
        _put(stdscr, curses, first + i, left_w, _GAP, len(_GAP), attrs.get("info", curses.A_NORMAL))
        j = rscroll + i
        if j < len(right):
            text, kind = right[j]
            on = j == rcursor
            _put(stdscr, curses, first + i, left_w + len(_GAP), text.ljust(right_w) if on else text, right_w,
                 selected if on else attrs.get(kind, curses.A_NORMAL))
    _chrome.draw(stdscr, curses, t, keys, has_color, context="")
    stdscr.refresh()
    return room


def hub(stdscr, t, came_from: "str | None", config=None) -> "str | None":
    """``bob --bob-tui``: every wizard, numbered with its function key. Arrows
    and Enter, a digit, or F2-F5 (which ``resolve`` raises from here as from
    anywhere) open one; the wizard just left is marked and selected (coming
    back, the selection stays on it — CONVENTIONS.md). ``q`` leaves BOB:
    returns None. Esc is not announced here and does nothing — it quit BOB
    too until the user found it a duplicate of ``q`` (27 November 2026).

    v0.52.0 (decided with the user, 13 December 2026) — under the art, the
    menu on the left and this host's summary on the right, read once a
    session behind a loading screen; Tab gives the arrows to the other
    column, r reads the summary again. Too narrow for two columns, the
    summary goes under the menu (asked by the user the same day)."""
    import curses
    global _SUMMARY
    from bob.tui import fixlog as _fl
    from bob.tui import _palette
    has_color = _palette.init_palette(curses)
    title = "  bob --bob-tui    " + t("switch.title")
    cursor = TARGETS.index(came_from) if came_from in TARGETS else 0
    focus, rcursor, rscroll = "menu", 0, 0
    from bob.tui import _chrome
    while True:
        h, w = stdscr.getmaxyx()
        logo = logo_rows(w)
        entries = _entries(t, came_from)
        left_w, right_w = _columns(w, entries)
        # Too narrow for two columns, the summary goes under the menu (asked
        # by the user, 13 December 2026), across the whole width.
        summary_w = right_w or max(10, w - 3)
        if _SUMMARY is None:
            _SUMMARY = read_summary(stdscr, curses, t, has_color, title, logo)
        keys = _HUB_SUMMARY_KEYS if focus == "summary" else _HUB_KEYS
        # The art only when the entries still fit under it: they come first.
        room = h - _chrome.BODY_TOP - _chrome.chrome_height(t, keys, w)
        if len(logo) + 1 + len(TARGETS) > room:
            logo = []
        top = logo + ([("", "body")] if logo else [])
        if not right_w:
            rows, at = _SUMMARY
            under = top + entries + [("", "body")]
            body = under + [(("  " + x) if x else x, k) for x, k in _summary_rows(t, rows, at, summary_w)]
            if focus == "summary":
                # The whole screen follows the summary's cursor (the menu goes up).
                selected = len(under) + rcursor
                rscroll = _fl._follow(selected, rscroll, max(1, room))
            else:
                selected, rscroll = len(top) + cursor, 0
                if len(body) > room:
                    hidden = len(body) - room + 1
                    body = body[:room - 1] + [("  " + t("host_summary.more", count=hidden), "info")]
            _fl._draw(stdscr, curses, t, title, body, keys, has_color, rscroll, selected, "")
        else:
            rows, at = _SUMMARY
            right = _summary_rows(t, rows, at, right_w)
            shown = max(1, room - len(top))
            if focus == "summary":
                rscroll = _fl._follow(rcursor, rscroll, shown)
            elif len(right) > shown and rscroll + shown < len(right):
                # What the column cannot show is said: how many rows, and how to reach them.
                hidden = len(right) - rscroll - shown + 1
                right = right[:rscroll + shown - 1] + [(t("host_summary.more", count=hidden), "info")]
            _draw_hub(stdscr, curses, t, title, top, entries, right, keys, has_color, left_w,
                      cursor if focus == "menu" else None, rcursor if focus == "summary" else None, rscroll)
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, keys)
        from bob.tui import _help
        if _help.handled(act, stdscr, curses, t, has_color, 'hub'):
            continue
        if act == _keys.QUIT:
            return None
        if act == _keys.LANG:
            _keys.toggle_language(config)
            _SUMMARY = None             # its words are the other language's now
        elif act == _keys.KEY_TABLE:
            # v0.49.0 (asked by the user, 5 December 2026) — every key, screen by screen.
            from bob.tui import key_table
            key_table.show(stdscr, curses, t, has_color)
        elif act == _keys.FOCUS:
            focus = "summary" if focus == "menu" else "menu"
        elif act == _keys.REREAD:
            _SUMMARY = None
            rcursor = rscroll = 0
        elif act in (_keys.MOVE, _keys.PAGE, _keys.EDGE) and focus == "summary":
            total = len(_summary_rows(t, *_SUMMARY, summary_w)) if _SUMMARY else 1
            rcursor = _fl._move(curses, act, ch, rcursor, list(range(total)), max(1, room - len(top)))
        elif act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor = _fl._move(curses, act, ch, cursor, list(range(len(TARGETS))), len(TARGETS))
        elif act == _keys.SELECT:
            return TARGETS[cursor]
        elif act and act.startswith("pick:"):
            return TARGETS[ch - ord("1")]


def _summary_rows(t, rows: "list[tuple[str, str]]", at: str, width: int) -> "list[tuple[str, str]]":
    """The summary's column: its heading, then its rows wrapped to *width*, the
    values aligned (bob/host_summary.py)."""
    from bob import host_summary as HS
    return [(t("host_summary.head", at=at), "title")] + HS.wrap(rows, width, HS.value_column(t))


def said(stdscr, t, target: str, why: str, runner=None) -> "int | None":
    """A wizard this session cannot open: its name and why, until Esc
    (returns None). v0.45.0 (B-058): when it needs root and the host has sudo
    or doas, ``r`` relaunches the whole menu through sudo or doas on that wizard — the
    command written in full on the screen. Once that menu is left, this
    session ends too (its exit code is returned: one ``q`` for both, decided
    by the user, 28 November 2026); if the command ends otherwise, this screen
    says so, with its code and the last line it wrote."""
    import curses
    from bob.tui import fixlog as _fl
    from bob.tui import _palette
    has_color = _palette.init_palette(curses)
    title = "  bob    " + t("switch." + target)
    from bob import _collector
    command = relaunch(target) if target in NEEDS_ROOT and not _collector.privileged() else None
    keys = _SAID_ROOT_KEYS if command else _SAID_KEYS
    base = [("  " + why, "warn")]
    if command:
        # The command on a line of its own, in the colour of a command: written
        # in full — at 80 columns, after the sentence, it was cut (measured in a
        # pty, 28 November 2026).
        # v0.46.0 — the tool the command below runs, named: the menu it relaunches
        # runs as the calling account, root serving it (B-055 step 4).
        base.append(("  " + t("switch.relaunch", tool=command[0]), "info"))
        base.append(("    " + " ".join(command), "verbatim"))
    body = list(base)
    while True:
        _fl._draw(stdscr, curses, t, title, body, keys, has_color, 0, None, "")
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, keys)
        from bob.tui import _help
        if _help.handled(act, stdscr, curses, t, has_color, 'needs_root'):
            continue
        if act == _keys.BACK:
            return None
        if act == _keys.ROOT:
            # v0.46.0 (B-060) — asked first, as everywhere a command runs.
            if not _confirmed(stdscr, t, command):
                continue
            code, last = _as_root(stdscr, command, runner)
            if code == 0:
                return 0
            body = base + [("  " + t("switch.relaunch_ended", code=code), "alert")]
            if last:
                body.append(("  " + last, "body"))
            if "--bob-tui=" in last and "nknown option" in last:
                # Tried by the user (28 November 2026): the bob root found was
                # an older BOB (0.44.0), which does not know --bob-tui=SCREEN.
                # Short lines and the command on its own: nothing wraps here.
                from bob._privilege import with_privilege
                body.append(("  " + t("switch.relaunch_older"), "info"))
                body.append(("  " + t("switch.relaunch_older_then"), "info"))
                body.append(("    " + with_privilege("sudo " + _COMMAND[target]), "verbatim"))
            fresh(stdscr)
