"""v0.49.0 (B-063) — ``--bob-tui``'s sixth entry (F7): an audit, run, read,
and the fixes chosen from it applied.

Decided with the user (30 November and 5 December 2026):

- **The terminal handed over.** The audit is the command line's own: BOB's
  screen is paused, the exact command shown and confirmed first (``sudo bob
  -d …`` through the person's own sudo or doas — an audit is root's since
  0.44.0), then it runs on the terminal as it does there: its progress, its
  duration, Ctrl+C stops it. Enter comes back to BOB. Nothing of the audit
  is done twice in the code: same audit, another screen.
- **Read in --manage-logs's preview**: the report just written opens there
  (score, findings, comparison, computation, history, notes).
- **The fixes chosen on the screen** (Space ✔), from the list the report's
  state keeps (``bob.fixes.fix_state``), then applied alone: ``--fix --apply
  --fix-only=KEY,…`` — an audit made afresh first (a firewall rule's number
  moves), each command still asked one by one, ``-y`` never offered.
- **Before the audit**: the profile, the sections (✔ among those --check
  takes; the ones always on stay) and ``--exhaustive``; the command line's
  defaults.

Like every module under bob/tui, this one never imports curses at top level.
"""

from __future__ import annotations

import re
import shlex
from pathlib import Path
from typing import NamedTuple

from bob.tui import _keys

_HOME_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.HELP) + _keys.LANDING_EXIT
#: The fixes of the last report: Space marks one, a marks all, x applies the
#: marked ones (else the one under the cursor); once something is marked, u.
_FIX_KEYS = _keys.NAVIGATION + (_keys.TOGGLE, _keys.ALL, _keys.RUN, _keys.HELP) + _keys.NESTED_EXIT
_FIX_MARKED_KEYS = _keys.NAVIGATION + (_keys.TOGGLE, _keys.UNMARK, _keys.RUN, _keys.HELP) + _keys.NESTED_EXIT
#: The exact command before it runs: read, then x asks.
_COMMAND_KEYS = _keys.NAVIGATION + (_keys.RUN, _keys.HELP) + _keys.NESTED_EXIT
#: v0.49.0 (B-060) — only reads: x runs the one under the cursor, nothing to mark.
_FIX_READS_KEYS = _keys.NAVIGATION + (_keys.RUN, _keys.HELP) + _keys.NESTED_EXIT
#: No fix --fix --apply runs: read only, nothing to mark nor to run.
_FIX_NONE_KEYS = _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT
# v0.59.0 (B-124, lot 3) — the pont: a finding chosen opens its assisted edit.
_EDITS_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.HELP) + _keys.NESTED_EXIT

#: The landing screen's rows, in order.
ROWS = ("profile", "sections", "exhaustive", "lang", "run", "report", "fixes", "edits")

#: v0.49.0 — off in the test suite (tests/conftest.py), as the team's x: whether
#: sudo or doas is on the machine running it must not change the screens.
OFFER_RUN = True


class Choices:
    """What the next audit is asked: a profile ("" — none given, BOB's own
    choice), sections ([] — all of them), ``--exhaustive``, its language
    ("" — the screen's, which l switches; "en" or "fr" once chosen)."""

    def __init__(self):
        self.profile = ""
        self.sections: "list[str]" = []
        self.exhaustive = False
        self.lang = ""

    def language(self) -> str:
        """The audit's language: the one chosen, else the screen's."""
        from bob import i18n
        return self.lang or ("fr" if i18n.current_lang() == "fr" else "en")

    def argv(self) -> "list[str]":
        """The audit's options, as the command line takes them."""
        out = []
        if self.profile:
            out.append(f"--profile={self.profile}")
        if self.sections:
            out.append("--check=" + ",".join(self.sections))
        if self.exhaustive:
            out.append("--exhaustive")
        return out


def profiles() -> "list[str]":
    """The profiles BOB ships, by name."""
    from bob.profiles import _BUILTIN_PROFILES_DIR
    return sorted(p.stem for p in _BUILTIN_PROFILES_DIR.glob("*.conf"))


#: v0.54.0 — a personal profile's name, as the picker offers it: what a file
#: name says on the screen without a control character, a blank or a hidden
#: file's dot.
_PROFILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")


class Personal(NamedTuple):
    """The person's own profiles (the folder --profile searches first), as
    read: their names; the folder refused (``unreadable``: none listed, and
    said); the ``.conf`` files not offered, their name not a profile's."""

    names: "list[str]"
    unreadable: bool
    skipped: int


def personal_profiles() -> Personal:
    """v0.54.0 — asked by the user (18 December 2026): the profiles --profile
    takes from ``~/.config/bob/profiles``, beside BOB's own. iterdir, never
    glob: a glob answers nothing to a refused folder."""
    from bob._fs import strict_is_file
    from bob.profiles import _USER_PROFILES_DIR
    try:
        entries = sorted(_USER_PROFILES_DIR.iterdir())
    except (FileNotFoundError, NotADirectoryError):
        return Personal([], False, 0)
    except OSError:
        return Personal([], True, 0)
    names, skipped = [], 0
    for entry in entries:
        if not entry.name.endswith(".conf"):
            continue
        try:
            if not strict_is_file(entry):
                continue
        except OSError:
            skipped += 1
            continue
        if _PROFILE_NAME.match(entry.name[:-5]):
            names.append(entry.name[:-5])
        else:
            skipped += 1
    return Personal(names, False, skipped)


def sections() -> "list[str]":
    """The sections ``--check`` takes, without the ones always on."""
    from bob.runner import _ALL_SECTIONS, _ALWAYS_ON_SECTIONS
    return sorted(s for s in _ALL_SECTIONS if s not in _ALWAYS_ON_SECTIONS)


def prefix() -> "list[str] | None":
    """The words before the audit: none as root, the person's own sudo or doas
    otherwise, None when the host has neither (or the tests say so)."""
    if not OFFER_RUN:
        return None
    from bob import team
    return team.run_prefix()


def command(words: "list[str]", choices: Choices, extra: "list[str] | None" = None) -> "list[str]":
    """The command run: ``bob -d`` (the report the preview reads is written
    only with it), the choices, *extra*, the audit's language. ``bob`` is
    named, not the path of the running one, as the relaunch with root does
    (decided by the user, 28 November 2026): root takes its own PATH."""
    lang = "--french" if choices.language() == "fr" else "--english"
    return words + ["bob", "-d"] + choices.argv() + (extra or []) + [lang]


# ---------------------------------------------------------------------------
# The reports
# ---------------------------------------------------------------------------

def report_dirs() -> "list[Path]":
    """Where an audit writes its report: the folders --manage-logs tracks, and
    the team's shared one."""
    from bob import manage_logs, shared_reports
    from bob.config import UserConfig
    dirs = manage_logs._declared_dirs(UserConfig.load())
    return dirs + ([shared_reports.DIR] if shared_reports.DIR not in dirs else [])


def reports() -> "list[Path]":
    """Every report BOB can see, newest first (their names carry the time)."""
    from bob import manage_logs
    found = [p for d in report_dirs() for p in manage_logs._reports_in(d)]
    return sorted(set(found), key=lambda p: p.name, reverse=True)


def newest() -> "Path | None":
    found = reports()
    return found[0] if found else None


# ---------------------------------------------------------------------------
# The terminal handed over
# ---------------------------------------------------------------------------

def handover(stdscr, argv: "list[str]", t, runner=None, wait=None) -> int:
    """Run *argv* on the terminal, BOB's screen paused: its output shown as on
    the command line — never captured — then Enter comes back to BOB. Its exit
    code. Ctrl+C reaches the command, not this session (as bob/tui/switch.py's
    _as_root). *runner* and *wait* are seams for the tests."""
    import curses
    import signal
    import subprocess
    from bob.tui import switch
    runner = runner or subprocess.run
    wait = wait or _wait_enter
    curses.def_prog_mode()
    curses.endwin()
    before = signal.signal(signal.SIGINT, signal.SIG_IGN)
    switch._paused(argv)
    try:
        code = runner(argv, check=False,
                      preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL)).returncode
    except OSError as exc:
        code = 127
        _say(t("audit_tui.not_started", reason=exc.strerror or str(exc)))
    try:
        wait(t("audit_tui.back_to_bob", code=code))
    finally:
        signal.signal(signal.SIGINT, before)
        curses.reset_prog_mode()
    stdscr.erase()
    stdscr.refresh()
    return code


def _say(text: str) -> None:
    import sys
    try:
        sys.stdout.write("\n" + text + "\n")
        sys.stdout.flush()
    except (OSError, ValueError):
        pass


def _wait_enter(text: str) -> None:
    """The line under the command's output, and Enter read from the terminal."""
    _say(text)
    try:
        input()
    except (EOFError, KeyboardInterrupt, OSError):
        pass


# ---------------------------------------------------------------------------
# Screens
# ---------------------------------------------------------------------------

def _home_rows(t, choices: Choices, last: "Path | None") -> "list[tuple[str, str]]":
    from bob import compare
    from bob.config import UserConfig
    saved = UserConfig.load().get_profile()
    profile = (choices.profile if choices.profile
               else t("audit_tui.profile_saved", profile=saved) if saved else t("audit_tui.profile_detected"))
    chosen = (t("audit_tui.sections_some", count=len(choices.sections), names=", ".join(choices.sections))
              if choices.sections else t("audit_tui.sections_all"))
    rows = [("  " + t("audit_tui.row_profile", profile=profile), "body"),
            ("  " + t("audit_tui.row_sections", sections=chosen), "body"),
            ("  " + t("audit_tui.row_exhaustive", value=t("audit_tui.yes" if choices.exhaustive else "audit_tui.no")),
             "body"),
            ("  " + t("audit_tui.row_lang", lang=t("audit_tui.lang_" + choices.language())), "body"),
            ("  ▶ " + t("audit_tui.row_run"), "ok")]
    if last is None:
        rows += [("  " + t("audit_tui.row_no_report"), "info"), ("  " + t("audit_tui.row_no_fixes"), "info"),
                 ("  " + t("audit_tui.row_no_edits"), "info")]
        return rows
    rows.append(("  " + t("audit_tui.row_report", name=last.name, folder=str(last.parent)), "body"))
    fixes = compare.load_report_fixes(last)
    if fixes is None:
        rows.append(("  " + t("audit_tui.row_fixes_unkept"), "info"))
    elif not fixes:
        rows.append(("  " + t("audit_tui.row_fixes_none"), "info"))
    else:
        rows.append(("  " + t("audit_tui.row_fixes", auto=sum(f["kind"] in ("auto", "steps") for f in fixes),
                               reads=sum(f["kind"] == "read" for f in fixes),
                               other=sum(f["kind"] not in ("auto", "steps", "read") for f in fixes)), "body"))
    from bob import config_files as C
    editable = C.editable_findings(last)
    if editable:
        rows.append(("  " + t("audit_tui.row_edits", count=len(editable)), "body"))
    else:
        rows.append(("  " + t("audit_tui.row_no_edits"), "info"))
    return rows


def selectable(last: "Path | None") -> "list[int]":
    """The rows the cursor stops on: those Enter acts on. Not the last
    report's, when there is none; not its fixes', when its state kept none or
    lists none (asked by the user, 5 December 2026: a line the cursor reaches
    but that opens nothing misleads)."""
    from bob import compare
    rows = [i for i, r in enumerate(ROWS) if r not in ("report", "fixes", "edits")]
    if last is not None:
        rows.append(ROWS.index("report"))
        if compare.load_report_fixes(last):
            rows.append(ROWS.index("fixes"))
        from bob import config_files as C
        if C.editable_findings(last):
            rows.append(ROWS.index("edits"))
    return sorted(rows)


def run(stdscr, config, t) -> int:
    """The landing screen, until q (Esc: the menu of every wizard)."""
    import curses
    from bob import manage_logs as ml
    from bob.tui import _chrome
    from bob.tui import fixlog as _fl
    try:
        curses.curs_set(0)
    except curses.error:
        pass
    has_color = ml._init_colors_ml()
    choices = Choices()
    cursor, status = ROWS.index("run"), ""
    title = "  bob --bob-tui    " + t("audit_tui.title")
    while True:
        last = newest()
        rows = selectable(last)
        if cursor not in rows:
            cursor = ROWS.index("run")
        body = _home_rows(t, choices, last)
        said = [("  " + _said(t, "how"), "info")]
        if not choices.profile:
            # v0.54.0 — asked by the user (18 December 2026): none given, the
            # line says one can be (Enter on Profile), as --profile does.
            said.insert(0, ("  " + t("audit_tui.profile_how"), "info"))
        body += [("", "body")] + _fl._wrap(said, stdscr.getmaxyx()[1])
        _fl._draw(stdscr, curses, t, title, body, _HOME_KEYS, has_color, 0, cursor, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _HOME_KEYS)
        from bob.tui import _help
        if _help.handled(act, stdscr, curses, t, has_color, "audit_home"):
            continue
        if act == _keys.QUIT:
            return 0
        if act == _keys.LANG:
            _keys.toggle_language(config)
        elif act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor = _fl._move(curses, act, ch, cursor, rows, len(ROWS))
        elif act == _keys.SELECT:
            row = ROWS[cursor]
            if row == "profile":
                status = _pick_profile(stdscr, t, choices)
            elif row == "sections":
                status = _pick_sections(stdscr, curses, t, has_color, choices)
            elif row == "exhaustive":
                choices.exhaustive = not choices.exhaustive
            elif row == "lang":
                choices.lang = "en" if choices.language() == "fr" else "fr"
            elif row == "run":
                status = _run_audit(stdscr, curses, t, has_color, choices)
            elif row == "report":
                status = _open(stdscr, t, last) if last else _chrome.info(t("audit_tui.row_no_report"))
            elif row == "edits":
                status = _edits(stdscr, curses, t, has_color, last)
            else:
                status = _fixes(stdscr, curses, t, has_color, choices, last)


def _said(t, key: str, **kw) -> str:
    """*key* as this session runs commands: through sudo or doas (named), as
    root, or — neither on the host — not at all."""
    words = prefix()
    if words is None:
        return t("audit_tui.no_privilege")
    if not words:
        return t(f"audit_tui.{key}_root", **kw)
    return t(f"audit_tui.{key}", tool=words[0], **kw)


def _pick_profile(stdscr, t, choices: Choices) -> str:
    """The profile, among BOB's own and the person's (v0.54.0) — or none
    given (BOB's choice). Said: an explicit profile is kept for the audits
    after (as --profile is); where the person's are, or that their folder
    could not be read, or how many of its files are not offered."""
    from bob.profiles import _USER_PROFILES_DIR
    from bob.sysinfo import get_user_home
    from bob.tui.cron import _curses_choice_screen
    builtin, mine = profiles(), personal_profiles()
    folder = str(_USER_PROFILES_DIR)
    if _USER_PROFILES_DIR.is_relative_to(get_user_home()):
        folder = "~/" + _USER_PROFILES_DIR.relative_to(get_user_home()).as_posix()
    names = builtin + [n for n in mine.names if n not in builtin]
    options = [t("audit_tui.profile_none")]
    for name in names:
        if name not in mine.names:
            options.append(name)
        elif name in builtin:
            options.append(t("audit_tui.profile_yours_instead", name=name))
        else:
            options.append(t("audit_tui.profile_yours", name=name))
    hint = [t("audit_tui.profile_kept")]
    if mine.unreadable:
        hint.append(t("audit_tui.profile_folder_unread", folder=folder))
    elif mine.names:
        hint.append(t("audit_tui.profile_folder", folder=folder))
    else:
        hint.append(t("audit_tui.profile_folder_none", folder=folder))
    if mine.skipped:
        hint.append(t("audit_tui.profile_skipped", count=mine.skipped))
    current = names.index(choices.profile) + 1 if choices.profile in names else 0
    picked = _curses_choice_screen(stdscr, t, "  bob --bob-tui    " + t("audit_tui.title"),
                                   t("audit_tui.profile_prompt"), options, current,
                                   hint="\n".join(hint))
    if picked is not None:
        choices.profile = "" if picked == 0 else names[picked - 1]
    return ""


def _pick_sections(stdscr, curses, t, has_color, choices: Choices) -> str:
    """The sections, ticked (✔); every box ticked, or none given, is all of them."""
    from bob.tui import _chrome
    from bob.tui.team import _checks
    names = sections()
    items = [(n, f"{n} — {t('sections.descriptions.' + n)}") for n in names]

    def load():
        return set(choices.sections) if choices.sections else set(names)

    def apply(chosen):
        if not chosen:
            return _chrome.refused(t("audit_tui.sections_none"))
        choices.sections = [] if set(chosen) >= set(names) else [n for n in names if n in chosen]
        return _chrome.done(t("audit_tui.sections_set", sections=", ".join(choices.sections)
                              if choices.sections else t("audit_tui.sections_all")))
    _checks(stdscr, curses, t, has_color, "  bob --bob-tui    " + t("audit_tui.sections_title"),
            items, load, apply, all_label=t("audit_tui.sections_all"), topic="audit_sections")
    return ""


def _confirmed_run(stdscr, curses, t, has_color, argv: "list[str]", lines: "list[str]") -> bool:
    """*argv* on a page of its own, word for word, what it will do under it;
    x then y runs it."""
    from bob.tui import _chrome
    from bob.tui import fixlog as _fl
    _h, w = stdscr.getmaxyx()
    steps = argv if argv and isinstance(argv[0], list) else [argv]    # v0.49.0 (B-060): steps, one a line
    # Wrapped, never cut: measured on the Mint, --french stopped at "--fren".
    # Quoted as a shell reads it (Mint bench, 5 December 2026): "stat /usr/local/bin/bob
    # bench suid" read as three arguments where BOB passes one.
    body = [("", "body")] + _fl._wrap([("    " + shlex.join(step), "verbatim") for step in steps], w) + [("", "body")]
    body += _fl._wrap([("  " + line, "info") for line in lines], w)
    title = "  bob --bob-tui    " + t("audit_tui.command_title")
    if _fl._read(stdscr, curses, t, title, body, _COMMAND_KEYS, has_color, topic="audit_home") != _keys.RUN:
        return False
    return _chrome.ask_confirm(stdscr, curses, t, t("audit_tui.confirm",
                                                    command=" && ".join(shlex.join(step) for step in steps)))


def _run_audit(stdscr, curses, t, has_color, choices: Choices) -> str:
    from bob.tui import _chrome
    words = prefix()
    if words is None:
        return _chrome.refused(t("audit_tui.no_privilege"))
    argv = command(words, choices)
    if not _confirmed_run(stdscr, curses, t, has_color, argv, [_said(t, "what_runs")]):
        return _chrome.info(t("team_wizard.cancelled"))
    before = set(reports())                  # the reports there before: the new one is the audit's
    return _after(stdscr, t, handover(stdscr, argv, t), before)


def _after(stdscr, t, code: int, before: "set[Path]") -> str:
    """Back from the terminal: the report the command wrote, opened in the
    preview — or what it ended with, when it wrote none."""
    from bob.tui import _chrome
    written = [p for p in reports() if p not in before]
    meaning = t(f"audit_tui.code.{code}") if code in (0, 1, 2, 3, 4) else t("audit_tui.code.other", code=code)
    if not written:
        return _chrome.refused(t("audit_tui.no_report", code=code, meaning=meaning))
    _open(stdscr, t, written[0])
    return _chrome.info(t("audit_tui.ended", code=code, meaning=meaning, name=written[0].name))


def _open(stdscr, t, report: Path) -> str:
    """*report* in --manage-logs's preview, its neighbours on ← →."""
    from bob import manage_logs as ml
    ml._curses_preview_log(stdscr, report, t, peers=ml._reports_in(report.parent, newest_first=True))
    return ""


def _edits(stdscr, curses, t, has_color, last: "Path | None") -> str:
    """v0.59.0 (B-124) — the pont: the last report's WARN/ALERT findings an
    assisted edit can set right, numbered; Enter opens the one under the cursor
    in ``--manage-config``'s assisted editor, on the file that holds its
    directive. Esc goes back. The list is the report's, not a fresh audit's."""
    from bob import config_files as C
    from bob.tui import _chrome
    from bob.tui import config as _config
    from bob.tui import fixlog as _fl
    if last is None:
        return _chrome.info(t("audit_tui.row_no_report"))
    items = C.editable_findings(last)
    title = "  bob --bob-tui    " + t("audit_tui.edits_title", name=last.name)
    if not items:
        # A page to read, with no key to act announced (a screen accepts exactly
        # the keys it announces).
        _h, w = stdscr.getmaxyx()
        body = _fl._wrap([("  " + t("audit_tui.edits_none"), "info")], w)
        _fl._read(stdscr, curses, t, title, body, _FIX_NONE_KEYS, has_color, topic="audit_edits")
        return ""
    cursor, status = 0, ""
    while True:
        h, w = stdscr.getmaxyx()
        body = _fl._wrap([("  " + t("audit_tui.edits_head", count=len(items)), "body")], w) + [("", "body")]
        rows: "list[int]" = []
        for i, f in enumerate(items):
            rows.append(len(body))
            # v0.59.0 (B-124) — ⚠ + the warn tone mark each row as a finding
            # (the state BOB measured, to set right), not a setting to adopt.
            body.append((f"  {i + 1:>2}  ⚠ {f.label}", "warn"))
        body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, _EDITS_KEYS, w))
        _fl._draw(stdscr, curses, t, title, body, _EDITS_KEYS, has_color,
                  _fl._follow(rows[cursor], 0, body_h), rows[cursor], status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _EDITS_KEYS)
        from bob.tui import _help
        if _help.handled(act, stdscr, curses, t, has_color, "audit_edits"):
            continue
        if act == _keys.BACK:
            return ""
        if act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor = rows.index(_fl._move(curses, act, ch, rows[cursor], rows, body_h))
        elif act == _keys.SELECT:
            f = C.edit_file(items[cursor].targets[0])
            if f is None:
                status = _chrome.info(t("audit_tui.edits_no_file"))
            else:
                _config._file(stdscr, curses, t, has_color, f,
                              start=items[cursor].targets[0].directive)


def _fixes(stdscr, curses, t, has_color, choices: Choices, last: "Path | None") -> str:
    """The fixes of the last report: those BOB applies, numbered and marked
    by Space (✔) — x applies the marked ones (else the one under the cursor)
    through ``--fix --apply --fix-only``, an audit made afresh, each command
    asked; the reads, which change nothing, x running the one under the
    cursor on the terminal (v0.49.0, B-060); under them, the ones BOB does
    not run, and why."""
    from bob import compare
    from bob import fixes as F
    from bob.tui import _chrome
    from bob.tui import fixlog as _fl
    if last is None:
        return _chrome.info(t("audit_tui.row_no_report"))
    kept = compare.load_report_fixes(last)
    if kept is None:
        return _chrome.info(t("audit_tui.row_fixes_unkept"))
    auto = [f for f in kept if f["kind"] in ("auto", "steps")]
    reads = [f for f in kept if f["kind"] == "read"]
    other = [f for f in kept if f["kind"] not in ("auto", "steps", "read")]
    items = auto + reads
    title = "  bob --bob-tui    " + t("audit_tui.fixes_title", name=last.name)

    def _label(f) -> str:
        if f["kind"] != "steps":
            return f["message"]
        return f["message"] + " " + t("audit_tui.fixes_steps", count=len(F.plan(f["cmd"])[0]))

    def _others() -> "list[tuple[str, str]]":
        out: "list[tuple[str, str]]" = []
        if other:
            out += [("", "body"), ("  " + t("audit_tui.fixes_other", count=len(other)), "warn")]
            for f in other:
                if f["kind"] == "manual" or not f["cmd"]:
                    why = t("audit_tui.fixes_manual")
                else:
                    why = t("audit_tui.reason." + (F.plan(f["cmd"])[1] or "shell"))
                # v0.59.0 (B-124) — ⚠ + warn tone, as on the edits screen: each
                # line is a finding (the measured state), not a setting to adopt.
                out.append(("    ⚠ " + f["message"] + f" ({why})", "warn"))
                if f["cmd"]:
                    out.append(("      " + f["cmd"], "verbatim"))
        return out

    if not items:
        # Nothing BOB runs: a page to read, with no key to mark or run
        # announced (a screen accepts exactly the keys it announces).
        _h, w = stdscr.getmaxyx()
        body = _fl._wrap([("  " + t("audit_tui.fixes_none"), "info")] + _others(), w)
        _fl._read(stdscr, curses, t, title, body, _FIX_NONE_KEYS, has_color, topic="audit_fixes")
        return ""
    marked: "set[int]" = set()
    cursor, status = 0, ""                   # an index into items
    while True:
        h, w = stdscr.getmaxyx()
        keys = (_FIX_MARKED_KEYS if marked else _FIX_KEYS) if auto else _FIX_READS_KEYS
        body: "list[tuple[str, str]]" = []
        if auto:
            body += _fl._wrap([("  " + t("audit_tui.fixes_head", count=len(auto)), "body")], w) + [("", "body")]
        rows: "list[int]" = []
        here = items[cursor]

        # External review (5 December 2026), measured at 80×24: under a long
        # list, the cursor's whole text and command, drawn below the list,
        # scrolled out of sight. They follow the cursor's row now.
        detail: "list[tuple[str, str]]" = []
        if len(f"    {cursor + 1:>2}  {_label(here)}") > w - 1:
            detail.append(("        " + _label(here), "body"))      # its row is cut at the edge
        detail.append(("        " + here["cmd"], "verbatim"))
        detail = _fl._wrap(detail, w)
        for i, f in enumerate(auto):
            on = i in marked
            rows.append(len(body))
            body.append((f"{' ✔' if on else '  '}{i + 1:>2}  {_label(f)}", "marked" if on else "body"))
            if i == cursor:
                body += detail
        if reads:
            if auto:
                body.append(("", "body"))
            body += _fl._wrap([("  " + t("audit_tui.fixes_reads", count=len(reads)), "body")], w) + [("", "body")]
            for j, f in enumerate(reads, len(auto) + 1):
                rows.append(len(body))
                body.append((f"  {j:>2}  {f['message']}", "body"))
                if j - 1 == cursor:
                    body += detail
        shown_to = rows[cursor] + len(detail)                     # the cursor's row and its detail
        body += _fl._wrap(_others(), w)
        body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, keys, w))
        top = min(_fl._follow(shown_to, 0, body_h), rows[cursor])
        _fl._draw(stdscr, curses, t, title, body, keys, has_color, top, rows[cursor], status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, keys)
        from bob.tui import _help
        if _help.handled(act, stdscr, curses, t, has_color, "audit_fixes"):
            continue
        if act == _keys.BACK:
            return ""
        if act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor = rows.index(_fl._move(curses, act, ch, rows[cursor], rows, body_h))
        elif act == _keys.TOGGLE:
            if cursor < len(auto):
                marked.symmetric_difference_update({cursor})
            else:
                status = _chrome.info(t("audit_tui.read_not_marked"))
        elif act == _keys.ALL:
            marked = set(range(len(auto)))
        elif act == _keys.UNMARK:
            marked.clear()
        elif act == _keys.RUN:
            if not marked and cursor >= len(auto):
                status = _run_read(stdscr, curses, t, has_color, here)
                continue
            chosen = [auto[i] for i in sorted(marked)] if marked else [auto[cursor]]
            done = _apply(stdscr, curses, t, has_color, choices, chosen)
            if done is None:
                status = _chrome.info(t("team_wizard.cancelled"))
            else:
                return done                  # applied, or refused: the landing screen says it


def _privileged(step: "list[str]", words: "list[str]") -> "list[str]":
    """*step* through the person's own sudo or doas (*words*; none as root),
    as --fix --apply runs a command: the sudo or doas BOB wrote in front of it
    gives way to theirs."""
    # External review (5 December 2026): /usr/bin/sudo is sudo too; a sudo
    # with nothing after it stays as written (as root it became no command).
    if step and Path(step[0]).name in ("sudo", "doas"):
        if len(step) == 1 or step[1].startswith("-"):
            return list(step)                # options of its own (sudo -u …): run as written
        return words + step[1:]
    return words + list(step)


def _steps_runner(steps: "list[list[str]]"):
    """A runner for :func:`handover` that runs *steps* in order, each said
    first, and stops at the first that fails; its exit code."""
    def runner(_argv, **kw):
        import subprocess
        import types
        code = 0
        for step in steps:
            _say("$ " + shlex.join(step))
            try:
                code = subprocess.run(step, **kw).returncode
            except OSError as exc:
                _say(exc.strerror or str(exc))
                code = 127
            if code:
                break
        return types.SimpleNamespace(returncode=code)
    return runner


def _run_read(stdscr, curses, t, has_color, entry: dict) -> str:
    """A read (v0.49.0, B-060): its steps shown, x then y, run on the terminal
    through the person's own sudo or doas, Enter back; nothing is changed,
    nothing journaled. Its outcome on the status line."""
    from bob import fixes as F
    from bob.tui import _chrome
    words = prefix()
    if words is None:
        return _chrome.refused(t("audit_tui.no_privilege"))
    steps, why = F.plan(entry["cmd"])
    if why:
        return _chrome.refused(t("audit_tui.reason." + why))
    argvs = [_privileged(step, words) for step in steps]
    if not _confirmed_run(stdscr, curses, t, has_color, argvs, [_said(t, "read_what_runs", count=len(argvs))]):
        return _chrome.info(t("team_wizard.cancelled"))
    shown = [w for i, a in enumerate(argvs) for w in (["&&"] if i else []) + a]
    code = handover(stdscr, shown, t, runner=_steps_runner(argvs))
    meaning = t(f"audit_tui.code_read.{'ok' if code == 0 else 'failed'}", code=code)
    return (_chrome.done if code == 0 else _chrome.refused)(meaning)


def _apply(stdscr, curses, t, has_color, choices: Choices, chosen: "list[dict]") -> "str | None":
    """The chosen fixes applied, or None when the command was not confirmed."""
    from bob.tui import _chrome
    words = prefix()
    if words is None:
        return _chrome.refused(t("audit_tui.no_privilege"))
    keys = list(dict.fromkeys(f["key"] for f in chosen if f["key"]))
    if not keys:
        return _chrome.refused(t("audit_tui.fixes_no_key"))
    argv = command(words, choices, ["--fix", "--apply", "--fix-only=" + ",".join(keys)])
    lines = [_said(t, "fix_what_runs", count=len(keys))]
    if not _confirmed_run(stdscr, curses, t, has_color, argv, lines):
        return None
    before = set(reports())
    return _after(stdscr, t, handover(stdscr, argv, t), before)
