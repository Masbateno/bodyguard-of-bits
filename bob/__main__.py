"""
BOB entry point.

Run as:
    sudo bob [OPTIONS]
    sudo python -m bob [OPTIONS]
"""

from __future__ import annotations

import contextlib
import json as _json
import logging
import os
import sys
import time as _time
import traceback
from contextlib import redirect_stdout
from datetime import datetime
from pathlib import Path

_log = logging.getLogger(__name__)

# `python3 bob` executes the package *directory*, which puts <repo>/bob at the
# head of sys.path and leaves its parent — where the package actually lives —
# off it entirely. The import below then fails with a bare traceback that says
# nothing about what to run instead.
#
# The message is a hardcoded English string, not an i18n key: i18n lives in
# `bob.i18n`, which is exactly what cannot be imported here. v0.9.1 shipped a
# bracketed-fallback key on a path with the same constraint and had to be
# hotfixed; the eighteen other CLIError raises use inline strings for the same
# reason.
#
# Only "no module named bob" is caught. A missing third-party dependency raises
# ImportError too, and swallowing that would replace one unhelpful traceback
# with a wrong explanation.
try:
    from bob import __version__ as VERSION
except ModuleNotFoundError as _exc:                        # pragma: no cover
    if _exc.name != "bob":
        raise
    _prog = Path(sys.argv[0]).name if sys.argv else "bob"
    print(
        f"✖ BOB could not import its own package.\n"
        f"\n"
        f"  '{_prog}' was run as a directory, which leaves the package's parent\n"
        f"  directory off sys.path. Use one of the supported forms instead:\n"
        f"\n"
        f"      sudo bob [OPTIONS]                  # the installed command\n"
        f"      sudo python3 -m bob [OPTIONS]       # from the repository root\n",
        file=sys.stderr,
    )
    # `from None`: the traceback is what made this unhelpful in the first
    # place, and the message above replaces it entirely.
    raise SystemExit(3) from None
from bob import i18n, output
from bob.cli import AuditConfig, CLIError, parse_args, print_help  # noqa: F401
from bob._tty import safe_input
from bob.completion import install_completion
from bob.config import UserConfig
from bob.display import build_risk_context_entries, print_audit_summary, print_correlations, print_exposure
from bob.correlation import run_correlations
from bob.exposure import compute_exposure
from bob.compare import build_baseline, compute_delta, display_delta, load_baseline, save_baseline
from bob.json_output import build_json_data
from bob.output import print_banner
from bob.profiles import load_profile
from bob.registry import ServiceRegistry
from bob.history import display_history, is_first_run, save_score
from bob.ignore import add_ignore_key, is_valid_ignore_key, load_ignore_keys, remove_ignore_key, _ignore_file_path
from bob.recurrence import load_recurrence, save_recurrence, update_recurrence
from bob.runner import (
    _ALL_SECTIONS, _section_enabled as _se, init_report, run_checks,
    validate_check_filters,
    sections_left_out,
    sections_run,
)
from bob.scoring import ScoreEngine
from bob.sysinfo import (
    collect_system_info, detect_default_profile, detect_network_context, shown_network_context,
)

# ---------------------------------------------------------------------------
# Exit codes — STABLE PUBLIC API
# ---------------------------------------------------------------------------
# These exit codes are part of BOB's public API. Scripts and CI pipelines may
# depend on them. They will not change within a major version (no removal,
# no semantic shift). New codes may be added at the end if needed.
#
# Documented in --help and DOCUMENTS/README_TECH.md.
# ---------------------------------------------------------------------------

EXIT_OK            = 0  # clean audit — no alerts, no warnings
EXIT_WARNINGS      = 1  # warnings detected (improvements suggested)
EXIT_ALERTS        = 2  # alerts detected (action required)
EXIT_ERROR         = 3  # technical error (CLI parsing, IO, internal)
EXIT_TARGET_MISSED = 4  # --target N and score < N, or anything could not be read
#                         (v0.16.2 widened this from "the score is an upper
#                          bound": making that property honest would have
#                          opened the gate on the least trustworthy run)


def _show_fix_journal(t) -> int:
    """v0.40.0 — ``bob --fix-journal``: the journal of --fix --apply, its
    verdict first. The exit code carries the verdict, for a script or a
    monitoring check: 0 intact, EXIT_ALERTS a falsification shown,
    EXIT_TARGET_MISSED something could not be checked."""
    from bob.fixlog import text_report
    c = output._c
    colour = {"alert": c.red_bold, "warn": c.yellow_bold, "ok": c.green_bold,
              "info": c.cyan, "verbatim": c.violet_bold, "body": ""}
    lines, overall = text_report(t)
    from bob import _names
    for text, kind in lines:
        tint = colour.get(kind, "")
        # v0.43.0 — the screen's name marks, not printed; v0.44.0 — a command
        # marked inside a line in violet, the rest of the line in its colour.
        pieces = []
        for piece, mark in _names.segments(text):
            if mark == "verbatim" and c.violet_bold:
                pieces.append(f"{c.violet_bold}{piece}{c.reset}{tint}")
            else:
                pieces.append(piece)
        text = "".join(pieces)
        print(f"{tint}{text}{c.reset}" if tint else text)
    return {"intact": EXIT_OK, "tampered": EXIT_ALERTS}.get(overall, EXIT_TARGET_MISSED)


def _bob_tui(config) -> int:
    """``--bob-tui``: the menu of every wizard on a terminal; without one, what
    each wizard is and the command that opens it."""
    from bob.tui import switch
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print(i18n.t("switch.plain"))
        for target in switch.TARGETS:
            print(f"  {switch._FKEY[target]}  {i18n.t('switch.' + target)}")
        return EXIT_OK
    import curses
    os.environ.setdefault("ESCDELAY", "25")
    first = config.bob_tui_start or "hub"   # v0.45.0 (B-058) — --bob-tui=SCREEN
    return curses.wrapper(lambda scr: switch.run(scr, first, None, config, i18n.t, check_first=True))


def _manage_team(config) -> int:
    """v0.43.0 (B-045) — ``--manage-team``: a full screen on a terminal (asked by
    the user: "a real wizard, like --manage-logs"), the numbered menu
    otherwise (a pipe, a script)."""
    from bob import team_wizard
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return team_wizard.run(i18n.t)
    return _screen_or(config, "team", "--manage-team", lambda: team_wizard.run(i18n.t))


def _screen_or(config, first: str, name: str, fallback) -> int:
    """The full screen *first* (F2-F6, Ctrl+G: v0.44.0, B-051); *fallback*
    only when it could not start (no terminfo, a terminal curses refuses).

    v0.48.0 — an error once the screen ran is never taken for a missing
    terminal: measured on Ubuntu 26.04 (5 December 2026), a request root
    refused, after an sshd file was written, ended in "editing needs a
    terminal", exit 0. It goes to main's handler (Fatal error, exit 3),
    after a line saying where what was written is traced."""
    import curses
    os.environ.setdefault("ESCDELAY", "25")
    from bob.tui import switch
    started = False

    def screen(scr):
        nonlocal started
        started = True
        return switch.run(scr, first, None, config, i18n.t)
    try:
        return curses.wrapper(screen)
    except (curses.error, OSError):
        if started:
            print(i18n.t("tui.stopped_on_error", screen=name), file=sys.stderr)
            raise
        return fallback()


def _manage_config(config) -> int:
    """v0.45.0 (B-048) — ``--manage-config``: a full screen on a terminal; what
    it would list otherwise (editing needs a terminal)."""
    from bob.tui import config as config_tui

    def text() -> int:
        print("\n".join(config_tui.text_report(i18n.t)))
        return EXIT_OK
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return text()
    return _screen_or(config, "config", "--manage-config", text)


def _manage_services(config) -> int:
    """v0.51.0 (B-076) — ``--manage-services``: a full screen on a terminal;
    the list otherwise (a command needs the screen: it is shown, then asked)."""
    from bob.tui import services as services_tui

    def text() -> int:
        print("\n".join(services_tui.text_report(i18n.t)))
        return EXIT_OK
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return text()
    return _screen_or(config, "services", "--manage-services", text)


def _trace_config(op: str, value: str) -> None:
    """v0.43.0 (B-045) — a configuration change that succeeded leaves a trace in
    the admin journal, whoever made it (bob/journals.py; category ``config``)."""
    from bob import journals
    journals.record("config", "config", op=op, value=str(value))


def _team_gate(attribute: str, action: str) -> bool:
    """v0.43.0 (B-045) — True to go on; see bob/team.py (nothing without a
    team declaration)."""
    from bob import team
    return team.gate(attribute, action, i18n.t)


def _screen_split(scope: "str | None" = None) -> "int | None":
    """v0.46.0 (B-055 step 4, bloc A — designed with the user, 3 December
    2026) — a team screen splits as the audit does: root serves a closed list
    of operations (bob/_collector.py) and returns the child's exit code here;
    the child, the account behind sudo or doas, goes on with the screen (None).
    Not root, or no account behind root (a root login, cron): None, as before.
    *scope*: its perimeter was asked by root, above (bob/_collector.py)."""
    from bob import _collector
    if scope is not None:
        _collector.mark_open(scope)
    if os.geteuid() != 0:
        return None
    from bob._sandbox import _invoker_identity
    identity = _invoker_identity()
    if identity is None:
        return None
    return _collector.split(identity)


def _said_not_own(refused) -> int:
    """v0.54.0 (B-103) — root, run for an account, refused one of its BOB
    files (a link, another's file…): said, nothing read nor written."""
    print("✖ " + i18n.t("cli.not_own_file", path=refused.filename, why=i18n.t("cli.not_own." + refused.reason)),
          file=sys.stderr)
    return EXIT_ERROR


def require_root() -> None:
    if os.geteuid() != 0:
        from bob._privilege import with_privilege
        raise PermissionError(with_privilege("This script must be run as root: sudo bob"))


# v0.8.2: helper hoisted to ``bob/_i18n_safe.py`` so other entry points
# (planned ``--test-webhook``, future stand-alone CLI paths) can share
# the same gating logic without importing __main__. Local alias kept so
# call sites read naturally + don't need to be retouched.
from bob._i18n_safe import t_or_hardcoded as _t_or_hardcoded
from bob.checks._run import path_exists
from bob.sysinfo import NotTheAccountsOwn, not_the_accounts_own, unlink_the_accounts_own


def _run(argv=None) -> int:
    try:
        config = parse_args(argv)
    except CLIError as exc:
        # T60: i18n is NOT initialised at this point — parse_args runs
        # before i18n.init(). The hardcoded "Error: " stays as fallback.
        # I-2 pass 7 (v0.8.1 audit): trailing colon-space is now embedded
        # in the locale value (``cli.error.prefix`` = ``"Erreur : "`` /
        # ``"Error: "``) so French typography (space-colon-space) ships
        # consistently. Pre-fix the hardcoded ``: `` after ``t()`` produced
        # ``"Erreur: …"`` (wrong French) and ``"Avertissement : échec du
        # webhook: …"`` (double-colon mixed-style).
        print(f"{_t_or_hardcoded('cli.error.prefix', 'Error: ')}{exc}", file=sys.stderr)
        return EXIT_ERROR

    # v0.45.0 (B-045) — --offline: no mail to the masters leaves the machine
    # either (said and written as such in the team journal).
    from bob import team_mail as _team_mail
    _team_mail.OFFLINE = config.offline

    if config.show_version:
        print(f"bob {VERSION}")
        return EXIT_OK

    if config.show_help:
        i18n.init(lang=config.lang)
        output.init(no_color=config.no_color)
        print_help(i18n.t, VERSION)
        return EXIT_OK

    if config.explain_key:
        i18n.init(lang=config.lang)
        output.init(no_color=config.no_color)
        from bob.explain import run_explain, run_explain_interactive
        if config.explain_key == "__interactive__":
            run_explain_interactive(i18n.t, config)
            return EXIT_OK
        # F4 (v0.12.0): an unknown key returns a non-zero exit so scripts can
        # tell "explained" from "no such key" (the exit codes are a stable API).
        found = run_explain(config.explain_key, i18n.t)
        return EXIT_OK if found else EXIT_ERROR

    if config.show_history:
        i18n.init(lang=config.lang)
        output.init(no_color=config.no_color)
        display_history(t=i18n.t)
        return EXIT_OK

    if config.fix_journal:
        i18n.init(lang=config.lang)
        output.init(no_color=config.no_color)
        return _show_fix_journal(i18n.t)

    # v0.43.0 (B-045) — the team declaration: shown to anyone, changed by root.
    if config.team:
        i18n.init(lang=config.lang)
        output.init(no_color=config.no_color)
        _code = _screen_split()
        if _code is not None:
            return _code
        from bob import team
        return team.run(config.team_args, i18n.t)

    # v0.43.0 (B-050) — the reports' size ceiling.
    if config.log_max_size is not None:
        i18n.init(lang=config.lang)
        output.init(no_color=config.no_color)
        require_root()
        from bob.manage_logs import ceiling_label, set_ceiling
        user_config = UserConfig.load()
        if user_config.refused is not None:
            return _said_not_own(user_config.refused)
        tone, lines = set_ceiling(user_config, config.log_max_size, i18n.t)
        glyph = {"done": "✔", "refused": "✖"}.get(tone, "ℹ")
        for line in lines:
            print(f"{glyph} {line}")
        print("  " + ceiling_label(user_config, i18n.t))
        return EXIT_OK if tone != "refused" else EXIT_ERROR

    # v0.45.0 (B-048) — the configuration files BOB audits.
    if config.manage_config:
        i18n.init(lang=config.lang)
        output.init(no_color=config.no_color)
        # v0.46.0 (B-055 step 4, bloc D) — the screen runs as the account
        # behind sudo or doas; root reads its files and writes from an intention.
        _code = _screen_split()
        if _code is not None:
            return _code
        return _manage_config(config)

    # v0.51.0 (B-076) — the services: read as the account; each command through
    # the person's own sudo or doas, written to the admin journal by root.
    if config.manage_services:
        i18n.init(lang=config.lang)
        output.init(no_color=config.no_color)
        _code = _screen_split()
        if _code is not None:
            return _code
        return _manage_services(config)

    # v0.43.0 (B-045) — the team, step by step.
    if config.manage_team:
        i18n.init(lang=config.lang)
        output.init(no_color=config.no_color)
        _code = _screen_split()
        if _code is not None:
            return _code
        return _manage_team(config)

    # v0.44.0 (asked by the user, 27 November 2026) — the menu of every wizard.
    if config.bob_tui:
        i18n.init(lang=config.lang)
        output.init(no_color=config.no_color)
        # v0.46.0 (B-055 step 4) — every screen it opens runs split: the menu too.
        _code = _screen_split()
        if _code is not None:
            return _code
        return _bob_tui(config)

    # v0.43.0 (B-045) — what is recorded, and the journals in text.
    if config.journals:
        i18n.init(lang=config.lang)
        output.init(no_color=config.no_color)
        _code = _screen_split()
        if _code is not None:
            return _code
        from bob import journals
        return journals.run(config.journals_args, i18n.t)

    if config.team_journal:
        i18n.init(lang=config.lang)
        output.init(no_color=config.no_color)
        _code = _screen_split()
        if _code is not None:
            return _code
        from bob import team
        lines, code = team.journal_lines(i18n.t)
        from bob import _names
        for line in lines:
            print(_names.plain(line))
        return code

    if config.list_checks:
        # I-3 (v0.7.4): --check=list now honours --lang for i18n.
        # v0.8.2: each section now displays a 1-line description sourced
        # from the ``sections.descriptions.<name>`` locale namespace.
        # Pre-v0.8.2 ``--check=list`` dumped raw section names with no
        # context, leaving new users guessing what ``hardening`` vs
        # ``kernel_hardening`` actually audit. The descriptions are short
        # (< 80 chars) so the 2-column layout still fits standard 80-col
        # terminals.
        i18n.init(lang=config.lang)
        from bob.runner import _ALWAYS_ON_SECTIONS as _AO_SECTIONS
        sections = sorted(_ALL_SECTIONS)
        name_col = max(len(s) for s in sections) + 2
        print(i18n.t("cli.list.header", count=len(sections)) + "\n")
        for name in sections:
            desc = i18n.t(f"sections.descriptions.{name}")
            # Fallback when no description is wired (renders as the bare
            # key in brackets). Skip rendering the description rather than
            # show the raw ``[sections.descriptions.X]`` placeholder.
            if desc.startswith("[") and desc.endswith("]"):
                print(f"  {name}")
            else:
                print(f"  {name:<{name_col}}— {desc}")
        print()
        print(i18n.t("cli.list.prefix_matching"))
        # M-1 (v0.7.0 Phase 2.1): list the always-on sections that --check
        # accepts as input (since M-7 in v0.7.0) so the help text matches
        # the validator's accepted vocabulary.
        always_on = sorted(_AO_SECTIONS)
        ao_col = max(len(s) for s in always_on) + 2 if always_on else 0
        print()
        print(i18n.t("cli.list.always_on_header", count=len(always_on)))
        for name in always_on:
            desc = i18n.t(f"sections.descriptions.{name}")
            if desc.startswith("[") and desc.endswith("]"):
                print(f"  {name}")
            else:
                print(f"  {name:<{ao_col}}— {desc}")
        print()
        print(i18n.t("cli.list.usage_header"))
        print(i18n.t("cli.list.usage_check"))
        print(i18n.t("cli.list.usage_skip"))
        return EXIT_OK

    if config.ignore_key:
        i18n.init(lang=config.lang)
        output.init(no_color=config.no_color)
        if not _team_gate('config', 'ignore'):
            return EXIT_OK
        # M-5 (v0.7.1): validate the key against the canonical EXPLAIN_KEYS
        # pattern BEFORE attempting the write. Pre-v0.7.1 a typo or a
        # quoted-multi-word value silently truncated to the first whitespace
        # and the next audit didn't ignore anything.
        if not is_valid_ignore_key(config.ignore_key):
            print(
                "✖ "
                + i18n.t("cli.ignore.invalid_key", requested=repr(config.ignore_key))
                + "\n  "
                + i18n.t("cli.ignore.invalid_key_hint"),
                file=sys.stderr,
            )
            return EXIT_ERROR
        # v0.16.2 — the shape was validated, the existence was not. A typo
        # such as `firewall.inactve` is well-formed, is written, and then
        # matches nothing for ever: the finding the operator meant to waive
        # keeps appearing while the ignore list says it is handled. `--check`
        # already refuses an unknown section with a suggestion; this warns and
        # still writes, because an ignore list may legitimately name a key for
        # a component absent from this host.
        _known = _known_finding_keys()
        _covered = _legacy_ignore_coverage(config.ignore_key, _known)
        if _covered:
            # v0.25.1 — a former name the engine still honours is not "a key
            # that will never suppress anything": ssh.x11_forwarding silences
            # both halves of its v0.10.1 split. Say what it covers instead.
            print("ℹ  " + i18n.t("cli.ignore.legacy_key",
                                 requested=config.ignore_key,
                                 covered=", ".join(_covered)),
                  file=sys.stderr)
        elif _known and config.ignore_key not in _known:
            import difflib
            _near = difflib.get_close_matches(config.ignore_key, sorted(_known), n=1, cutoff=0.6)
            print("⚠  " + i18n.t("cli.ignore.unknown_key",
                                 requested=config.ignore_key,
                                 suggestion=_near[0] if _near else "—"),
                  file=sys.stderr)

        _refused = not_the_accounts_own(_ignore_file_path())
        if _refused is not None:
            return _said_not_own(_refused)
        added = add_ignore_key(config.ignore_key)
        if added:
            print("✔ " + i18n.t("cli.ignore.added", requested=config.ignore_key))
            _trace_config("ignore", config.ignore_key)
            print("  " + i18n.t("cli.ignore.added_file", path=_ignore_file_path()))
        else:
            print("ℹ  " + i18n.t("cli.ignore.already_present", requested=config.ignore_key))
        return EXIT_OK

    # T57 (v0.8.1) — --unignore=KEY: remove from ignore.yml and exit
    if config.unignore_key:
        i18n.init(lang=config.lang)
        output.init(no_color=config.no_color)
        if not _team_gate('config', 'unignore'):
            return EXIT_OK
        if not is_valid_ignore_key(config.unignore_key):
            # Reuse the same invalid-key feedback as --ignore — the canonical
            # pattern is identical, the user's mental model shouldn't shift.
            print(
                "✖ "
                + i18n.t("cli.ignore.invalid_key", requested=repr(config.unignore_key))
                + "\n  "
                + i18n.t("cli.ignore.invalid_key_hint"),
                file=sys.stderr,
            )
            return EXIT_ERROR
        _refused = not_the_accounts_own(_ignore_file_path())
        if _refused is not None:
            return _said_not_own(_refused)
        removed = remove_ignore_key(config.unignore_key)
        if removed:
            print("✔ " + i18n.t("cli.ignore.removed", requested=config.unignore_key))
            _trace_config("unignore", config.unignore_key)
            print("  " + i18n.t("cli.ignore.added_file", path=_ignore_file_path()))
        else:
            print("ℹ  " + i18n.t("cli.ignore.not_present", requested=config.unignore_key))
        return EXIT_OK

    # v0.15.3 — -r/--reconfigure: delete the saved configuration and exit.
    #
    # The flag shipped in v0.1.0 and was advertised in --help and twice in the
    # man page, and BOB printed "To reset it: bob --reconfigure" on every run
    # that found a config — but nothing ever read ``config.reconfigure``. It
    # was parsed and dropped for fourteen minor versions.
    #
    # The original wording promised a wizard ("reset saved port configuration
    # and re-ask"); that wizard never existed. Profile and webhook persist from
    # their CLI flags, log_dir is asked by --manage-logs, and no <service>_port
    # key is ever written or read. So the honest contract is reset-and-exit:
    # the next run re-detects its defaults. Placed here, beside --ignore and
    # --unignore and *before* require_root(), because config.conf is a
    # per-user file resolved through SUDO_USER — root is not required to drop
    # your own configuration.
    if config.reconfigure:
        i18n.init(lang=config.lang)
        output.init(no_color=config.no_color)
        if not _team_gate('config', 'reconfigure'):
            return EXIT_OK
        user_config = UserConfig.load()
        if user_config.refused is not None:
            return _said_not_own(user_config.refused)
        if not user_config.exists():
            print("\u2139  " + i18n.t("cli.reconfigure.nothing"))
            return EXIT_OK
        print(i18n.t("cli.reconfigure.about_to", path=str(user_config.path)))
        for key in user_config.all_keys():
            print("    " + key)
        # Always confirms, with no -y bypass: the parser scopes -y to
        # --fix --apply and widening that documented contract for one
        # convenience is not worth it. The asymmetry with --reset-baseline,
        # which deletes silently, is deliberate — a baseline is regenerated by
        # the next audit, whereas config.conf holds hand-entered state (webhook
        # URL, log directories picked through the --manage-logs wizard) that
        # nothing can reconstruct.
        #
        # safe_input turns EOF into "", which is not "y" — Ctrl+D and any
        # non-interactive caller abort rather than confirm.
        answer = safe_input("  " + i18n.t("cli.reconfigure.confirm") + " ").strip().lower()
        if answer != "y":
            print("\u2139  " + i18n.t("cli.reconfigure.aborted"))
            return EXIT_OK
        try:
            user_config.reset()
        except OSError as exc:
            print(
                "\u2716 " + i18n.t("cli.reconfigure.failed", error=exc),
                file=sys.stderr,
            )
            return EXIT_ERROR
        print("\u2714 " + i18n.t("cli.reconfigure.done", path=str(user_config.path)))
        _trace_config("reconfigure", str(user_config.path))
        return EXIT_OK

    # v0.17.0 — --test-email: prove the transport, do not assume it
    if config.test_email:
        i18n.init(lang=config.lang)
        output.init(no_color=config.no_color)
        if not _team_gate('config', 'test_email'):
            return EXIT_OK
        from bob.config import EmailStore, _EMAIL_RE

        # Recipient: the address the cron job would notify. Saved addresses
        # first, so the test exercises what is actually configured rather than
        # something typed for the occasion.
        _store = EmailStore.load()
        if _store.refused is not None:               # v0.54.0 (B-103)
            return _said_not_own(_store.refused)
        _addrs = _store.all()
        if not _addrs:
            print("✖ " + i18n.t("cli.test_email.no_address"), file=sys.stderr)
            return EXIT_ERROR
        _to = _addrs[0]
        if not _EMAIL_RE.match(_to):
            # EmailStore.add validates, so reaching here means the file was
            # edited by hand. Name the file rather than blaming the address book.
            from bob.config import _DEFAULT_CONFIG_DIR, _EMAILS_FILENAME
            print("✖ " + i18n.t("cli.test_email.bad_address", to=_to,
                                path=str(_DEFAULT_CONFIG_DIR / _EMAILS_FILENAME)),
                  file=sys.stderr)
            return EXIT_ERROR

        # `which("sendmail")` is what the wizard asked, and it is not an answer:
        # a Postfix installed and never configured passes it. Say what was
        # established, then establish the rest by sending.
        import shutil as _shutil
        if not _shutil.which("sendmail"):
            print("✖ " + i18n.t("cli.test_email.no_sendmail"), file=sys.stderr)
            return EXIT_ERROR

        # Flushed: the verdict below goes to stderr, and an unflushed stdout
        # made a redirected run read as if the failure preceded the attempt.
        print("ℹ  " + i18n.t("cli.test_email.sending", to=_to), flush=True)
        try:
            from bob.report_markdown import send_html_email
            _ok = send_html_email(
                recipient=_to,
                subject=i18n.t("cli.test_email.subject"),
                html_content=(
                    "<html><body><p>"
                    + i18n.t("cli.test_email.body")
                    + "</p></body></html>"
                ),
                plain_text_fallback=i18n.t("cli.test_email.body"),
            )
        except Exception as _exc:            # noqa: BLE001
            print("\u2716 " + i18n.t("cli.test_email.failed", error=_exc),
                  file=sys.stderr)
            return EXIT_ERROR
        if not _ok:
            # sendmail exited non-zero. That is the case the wizard could never
            # see, and the whole reason this command exists.
            print("✖ " + i18n.t("cli.test_email.rejected"), file=sys.stderr)
            print("  " + i18n.t("cli.test_email.rejected_hint"), file=sys.stderr)
            return EXIT_ERROR
        print("✔ " + i18n.t("cli.test_email.accepted", to=_to))
        _trace_config("test_email", _to)
        print("  " + i18n.t("cli.test_email.accepted_caveat"))
        return EXIT_OK

    # v0.8.2 — --test-webhook smoke command
    if config.test_webhook:
        i18n.init(lang=config.lang)
        output.init(no_color=config.no_color)
        if not _team_gate('config', 'test_webhook'):
            return EXIT_OK
        t = i18n.t
        # v0.11.1 M-2: --offline is a global no-egress guard (air-gapped
        # environments). When it conflicts with the explicit --test-webhook
        # network smoke, the more restrictive flag wins: skip the POST cleanly
        # rather than silently violate the offline guarantee. The audit-time
        # webhook path already gates on ``not config.offline``; this mirrors it
        # for the explicit test command.
        if config.offline:
            print("ℹ  " + i18n.t("cli.test_webhook.offline_skipped"), file=sys.stderr)
            return EXIT_OK
        # Resolve URL: --webhook=URL takes precedence; otherwise use the saved
        # user config (same precedence as the real audit-time webhook path).
        # ``UserConfig`` is imported at module scope; do NOT re-import it inside
        # this function — a local ``from`` statement would shadow the
        # module-level binding and turn line 298 (audit path) into an
        # UnboundLocalError when ``--test-webhook`` isn't set.
        user_config = UserConfig.load()
        if user_config.refused is not None:
            return _said_not_own(user_config.refused)
        _url = config.webhook_url or user_config.get_webhook_url()
        if not _url:
            print(
                "✖ " + i18n.t("cli.test_webhook.no_url"),
                file=sys.stderr,
            )
            return EXIT_ERROR
        _fmt = config.webhook_format if config.webhook_format != "auto" \
            else user_config.get_webhook_format()
        try:
            from bob.webhook import redact_url_credentials, test_webhook
            _safe = redact_url_credentials(_url)
            print("ℹ  " + i18n.t("cli.test_webhook.posting", url=_safe))
            _status = test_webhook(_url, fmt=_fmt, t=t)
            print("✔ " + i18n.t("cli.test_webhook.success", url=_safe, status=_status))
            _trace_config("test_webhook", _safe)
            return EXIT_OK
        except Exception as _exc:  # noqa: BLE001
            # The WebhookError message is already locale-formatted via the
            # threaded ``t``; we just need a translated prefix.
            print(
                f"✖ {i18n.t('cli.test_webhook.failed')}: {_exc}",
                file=sys.stderr,
            )
            return EXIT_ERROR

    if config.install_completion:
        # Every other action branch inits i18n before printing; this one did
        # not, so both the needs-root error and install_completion()'s own
        # output printed bracketed fallbacks ([completion.installed], …). An
        # operator running --install-completion saw raw keys, in either locale.
        i18n.init(lang=config.lang)
        if os.geteuid() != 0:
            self_path = Path(sys.argv[0]).resolve()
            print(
                "✖ " + i18n.t("completion.needs_root") + "\n"
                "\n"
                "  ⚠ " + i18n.t("completion.needs_root_sudo_warning") + "\n"
                "\n"
                "  " + i18n.t("completion.needs_root_how") + "\n"
                f"    sudo {self_path} --install-completion",
                file=sys.stderr,
            )
            return EXIT_ERROR
        if not _team_gate("config", "install_completion"):
            return EXIT_OK
        _rc = install_completion()
        # v0.54.0 (B-103) — the link is made in a child, as the account behind
        # sudo or doas: only root, its parent, writes to the admin journal.
        if _rc == 0 and os.geteuid() == 0:
            _trace_config("install_completion", "")
        return _rc

    if config.reset_baseline:
        require_root()
        # I-3 (v0.7.4): --reset-baseline output now honours --lang.
        i18n.init(lang=config.lang)
        if not _team_gate('purge', 'reset_baseline'):
            return EXIT_OK
        # v0.53.0 — read where bob/compare.py says, not a copy taken at
        # import: bob/audit_account.py re-points it (rehome).
        from bob import compare as _compare
        if path_exists(_compare.BASELINE_PATH):
            try:
                # v0.54.0 (B-103) — through a descriptor on the account's own
                # folder: a linked ~/.config/bob led root's unlink elsewhere.
                unlink_the_accounts_own(_compare.BASELINE_PATH)
                print(i18n.t("cli.baseline.deleted", path=_compare.BASELINE_PATH))
                _trace_config("reset_baseline", str(_compare.BASELINE_PATH))
            except NotTheAccountsOwn as exc:
                return _said_not_own(exc)
            except OSError as exc:
                print(i18n.t("cli.baseline.delete_error", error=exc), file=sys.stderr)
                return EXIT_ERROR
        else:
            print(i18n.t("cli.baseline.not_found", path=_compare.BASELINE_PATH))
        return EXIT_OK

    i18n.init(lang=config.lang)
    t = i18n.t

    # An explicit --lang=<unsupported> falls back to English, but that fallback
    # was only a logger.warning — invisible to the user, who then wonders why
    # `--lang de` produced English with no word about it. --profile already
    # warns on an unknown name; --lang now matches. Auto-detected languages are
    # always normalised to a supported code, so only an explicit request reaches
    # this branch.
    if config.lang not in i18n.SUPPORTED_LANGS:
        output.print_warn(t("cli.lang.unsupported",
                            lang=config.lang, fallback=i18n.DEFAULT_LANG))

    # F6 (v0.12.0): validate --check / --skip tokens BEFORE the root gate.
    # The validation needs no privileges, so an unknown section name should
    # report "unknown check 'X'" rather than first demanding sudo. Pre-fix,
    # ``bob --check=typo`` (no sudo) printed "must be run as root", forcing the
    # operator to sudo + re-run only to then learn the token was wrong.
    _filter_error = validate_check_filters(config)
    if _filter_error:
        # T10 (v0.8.1): i18n the "Error:" prefix so a French audit emits
        # "Erreur :" instead of mixed-language output. The trailing message
        # may itself be EN today (CLIError messages aren't translated yet)
        # but at least the prefix matches the locale.
        # I-2 pass 7 (v0.8.1 audit): colon-space is now embedded in the
        # locale value — drop the hardcoded ``: `` to honour FR typography
        # convention (``"Erreur : message"`` not ``"Erreur: message"``).
        print(f"{t('cli.error.prefix')}{_filter_error}", file=sys.stderr)
        return EXIT_ERROR

    # C-fix (v0.12.1): surface an unknown --profile BEFORE the root gate (like
    # F6 does for --check/--skip), so `bob --profile=typo` without sudo reports
    # the bad name instead of first demanding root. Resolving a profile name
    # needs no privileges. Non-fatal — the audit still falls back to the
    # default once root is satisfied; this just removes the sudo round-trip
    # before the operator learns the name was wrong.
    _profile_prewarned = False
    if config.profile and config.profile not in ("", "default", "server"):
        from bob.profiles import lookup_profile_file
        _lookup = lookup_profile_file(config.profile)
        if _lookup.path is None:
            # A search BOB was refused entry to is not an absent profile.
            _key = ("audit.profile_search_blocked" if _lookup.unreadable
                    else "audit.profile_not_found")
            print(f"{t('cli.error.warning_prefix')}"
                  + t(_key, profile=config.profile,
                      dirs=", ".join(_lookup.unreadable)),
                  file=sys.stderr)
            _profile_prewarned = True

    # v0.44.0 (B-055) — the audit stays root's (decided with the user, 27
    # November 2026). Measured without root on three distributions, it was
    # honest but incomplete, and on Fedora 44 misleading: two whole domains
    # unread, the score up from 8 to 9, the exit code down from 2 to 1. What
    # B-055 needed was BOB not staying root for everything: plugins now run as
    # the calling account (bob/_sandbox.py, _drop_privileges).
    require_root()

    # v0.43.0 (B-045) — before the stdout of the machine modes is redirected,
    # so the question stays visible: an audit needs ``audit``; scheduling and
    # its management need ``config``; --manage-logs asks per action inside.
    if config.install_cron or config.manage_cron:
        if not _team_gate("config", "install_cron" if config.install_cron else "manage_cron"):
            return EXIT_OK
        # v0.46.0 (B-055 step 4, bloc B) — the perimeter asked by root, above;
        # then the screens run as the account behind sudo or doas; root serves
        # the jobs to this split only.
        _code = _screen_split("cron")
        if _code is not None:
            return _code
    elif not config.manage_logs:
        if not _team_gate("audit", "audit"):
            return EXIT_OK
    else:
        # v0.46.0 (B-055 step 4, bloc C) — --manage-logs asks the perimeter
        # per action, root deciding what root writes; the screen runs as the
        # account behind sudo or doas.
        _code = _screen_split()
        if _code is not None:
            return _code

    _machine_mode = config.json_mode or config.csv_mode or config.markdown_mode or config.html_mode
    # diff/breakdown suppress all audit output (bare print() calls bypass quiet=True)
    _silent_mode  = _machine_mode or config.breakdown_mode or config.diff_mode
    if _silent_mode:
        config.quiet = True
    _devnull = open(os.devnull, "w", encoding="utf-8") if _silent_mode else None

    try:
        with (redirect_stdout(_devnull) if _devnull else contextlib.nullcontext()):
            output.init(no_color=config.no_color, quiet=config.quiet, min_level=config.min_level)
            # v0.54.0 (B-103) — root reads nothing of the account behind sudo
            # or doas: its settings and its services.d are read by the child,
            # as that account, after the split below. Measured on a real Mint
            # (18 December 2026): read here by root, a config.conf linked to a
            # root-only file put that file's key=value lines into the child,
            # which wrote them back into the account's own config.conf on -p.
            from bob._sandbox import _invoker_identity as _behind_root
            _account_behind = _behind_root() is not None
            registry    = None if _account_behind else ServiceRegistry.load()
            user_config = None if _account_behind else UserConfig.load()

            if config.manage_logs:
                from bob.manage_logs import run_manage_logs
                return run_manage_logs(user_config, config, t)

            if config.install_cron:
                from bob.cron import run_install_cron
                return run_install_cron(user_config, config, t)

            if config.manage_cron:
                from bob.cron import run_manage_cron
                return run_manage_cron(config, t)

            # v0.45.0 (B-055, step 2, designed with the user, 28 November
            # 2026) — from here on, root no longer runs the audit (it keeps the collection and a
            # few checked operations): the audit itself runs
            # as the account behind sudo or doas (bob/_collector.py) — --fix
            # --apply too: its commands go through that person's own sudo
            # (step 3, bob/fixes.py). No account behind root (a root login,
            # cron): as before.
            from bob import _collector, shared_reports
            from bob._sandbox import _invoker_identity
            # v0.45.0 (B-055 step 3) — the team's reports folder, made by root
            # before the audit runs as the caller (who could not make it).
            try:
                from bob import team as _team
                for folder in shared_reports.close_personal():
                    print(f"  ⚠ {t('shared_reports.closed', path=folder, group=_team.group_name())}",
                          file=sys.stderr)
                shared_reports.ensure()
            except OSError as exc:
                print(f"  ⚠ {t('shared_reports.not_made', path=shared_reports.DIR, error=exc)}",
                      file=sys.stderr)
            _identity = _invoker_identity()
            # v0.53.0 (B-055 step 5, block A — designed with the user, 13
            # December 2026) — a scheduled audit with no account behind root
            # (the --install-cron script) splits too, its child the account
            # bob-audit (bob/audit_account.py): its own settings, history and
            # reports, nothing of root's read. Without a usable account it
            # stays root, as before, and says why.
            from bob import audit_account
            _as_audit_account = False
            _scheduled_as_root = ""
            _account = audit_account.for_this_run(_identity)
            _scheduled_run = audit_account.scheduled_run(_account)    # v0.54.0 (B-102)
            if _account is not None:
                if _account.identity is not None:
                    _identity, _as_audit_account = _account.identity, True
                else:
                    _scheduled_as_root = _account.why
                    print(f"  ⚠ {audit_account.said_as_root(_account.why, t)}", file=sys.stderr)
            if _identity is not None:
                # v0.53.0 — no person behind bob-audit: collections only.
                _code = _collector.split(_identity, _collector.collections() if _as_audit_account else None)
                if _code is not None:
                    return _code
                if _as_audit_account:
                    # Its own home from here: the paths computed when the
                    # modules were imported (by root), its settings, its
                    # services, its reports.
                    audit_account.rehome()
                    user_config = UserConfig.load()
                    registry = ServiceRegistry.load()
                    config.output_dir = str(audit_account.LOGS)
                else:
                    # v0.54.0 (B-103) — the account's own files, read as it.
                    user_config = UserConfig.load()
                    registry = ServiceRegistry.load()

            if user_config.exists():
                output.print_info(t("config.found", path=str(user_config.path)))
                output.print_dim(t("config.reconfigure_hint",
                                                   cmd=output.command("bob --reconfigure")))
            # Bash completion is not yet installed: point the operator to it on
            # every run until it is. pip/pipx cannot print a post-install
            # message, so the first audit (run right after install) is BOB's
            # earliest chance to say so, and later runs keep the reminder until
            # /etc/bash_completion.d/bob exists — then it goes silent. TTY-only
            # and suppressed under --quiet so it never pollutes piped output.
            from bob.completion import should_show_completion_hint
            if should_show_completion_hint(is_tty=sys.stdout.isatty(), quiet=config.quiet):
                self_path = Path(sys.argv[0]).resolve()
                output.print_dim(t("completion.enable_hint",
                                   cmd=output.command(f"sudo {self_path} --install-completion")))
            if not config.quiet:
                print()

            # Resolve audit profile: CLI flag > saved config > auto-detected role.
            # The fallback is no longer a hardcoded "server": on a graphical host
            # BOB auto-selects "desktop" so it is not over-strict (backup/auditd/
            # mac_policy). An explicit choice — CLI or saved — always wins, and
            # detection only relaxes (it never picks a stricter profile than
            # server). Measured on a real Linux Mint 22.3 (lightdm active).
            _explicit_profile = bool(config.profile or user_config.get_profile())
            _detected_profile = "server" if _explicit_profile else detect_default_profile()
            profile_name = config.profile or user_config.get_profile() or _detected_profile
            active_profile = load_profile(profile_name)
            if not _explicit_profile and _detected_profile == "desktop":
                output.print_info(t("audit.profile_autodetected_desktop"))
            if profile_name not in ("", "default", "server"):
                from bob.profiles import lookup_profile_file
                _shadow = lookup_profile_file(profile_name)
                if _shadow.path is not None and _shadow.unreadable:
                    output.print_warn(t(
                        "audit.profile_shadow_unchecked",
                        profile=profile_name, path=str(_shadow.path),
                        dirs=", ".join(_shadow.unreadable),
                    ))
            _profile_not_found = (
                profile_name not in ("", "default", "server")
                and active_profile.name != profile_name
            )
            # v0.12.1 (Fix B): persist an explicit --profile ONLY when it
            # resolved to a real profile. Pre-fix, `--profile=typo` saved the
            # bad name to config, so every later run fell back to the default
            # and silently lost the user's real saved profile.
            if config.profile and not _profile_not_found:
                user_config.set_profile(config.profile)
            if _profile_not_found and not _profile_prewarned:
                from bob.profiles import lookup_profile_file
                _blocked = lookup_profile_file(profile_name).unreadable
                output.print_warn(t(
                    "audit.profile_search_blocked" if _blocked
                    else "audit.profile_not_found",
                    profile=profile_name, dirs=", ".join(_blocked),
                ))

            if config.watch_mode:
                from bob.watch import run_watch
                return run_watch(
                    config, config.watch_interval, t, output,
                    registry, active_profile, VERSION,
                    user_config=user_config,
                )

            # v0.9.0 F-2: when --diff=PATH was passed, load the explicit
            # baseline file in strict mode so a missing/broken file surfaces
            # as a CLIError instead of the silent ``no baseline yet``
            # message. Bare --diff keeps the soft v0.8.x behaviour.
            if config.diff_baseline_path is not None:
                from bob.compare import BaselineLoadError
                try:
                    prev_baseline = load_baseline(
                        config.diff_baseline_path, strict=True,
                    )
                except BaselineLoadError as _exc:
                    print(
                        f"{t('cli.error.prefix')}{_exc}",
                        file=sys.stderr,
                    )
                    return EXIT_ERROR
            else:
                prev_baseline   = load_baseline()
            prev_recurrence = load_recurrence()
            curr_baseline   = None

            report   = init_report(config, user_config, t, VERSION)
            engine   = ScoreEngine(profile=active_profile)
            engine.ignore_keys = load_ignore_keys()
            sys_info = collect_system_info(VERSION, config.lang)
            if _as_audit_account:
                # Collected by root, which named itself: the audit is the account's.
                sys_info.user = audit_account.NAME
                sys_info.config_path = str(audit_account.CONFIG / "config.conf")
            # M-5 (v0.7.4): pass localised labels so `--french` reports have
            # a French header block (pre-v0.7.4: hardcoded English).
            report.write_header(sys_info, labels={
                "system_information": t("banner.system_information"),
                "system":             t("banner.system"),
                "host":               t("banner.host"),
                "kernel":             t("banner.kernel"),
                "firewall":           t("banner.firewall"),
                "user":               t("banner.user"),
                "language":           t("banner.language"),
                "port_config":        t("banner.port_config"),
                "not_installed":      t("banner.not_installed"),
            })
            if _scheduled_as_root:
                # v0.53.0 (B-055 step 5) — what ran as root, and why, in the report itself.
                report.write_raw(audit_account.said_as_root(_scheduled_as_root, t))

            if not config.quiet:
                not_installed = t("banner.not_installed")
                print_banner(
                    version=VERSION,
                    subtitle=t("banner.subtitle"),
                    system=sys_info.os_name,
                    host=sys_info.hostname,
                    kernel=sys_info.kernel,
                    ufw_version=(sys_info.ufw_version
                                 if sys_info.ufw_version else not_installed),
                    iptables=sys_info.iptables_version or not_installed,
                    nftables=sys_info.nftables_version or not_installed,
                    firewalld=(sys_info.firewalld_version if sys_info.firewalld_version
                               else (t("banner.installed_inactive")
                                     if sys_info.firewalld_present else not_installed)),
                    init_system=sys_info.init_system or not_installed,
                    awall=(t("banner.awall_policies", policies=sys_info.awall)
                           if sys_info.awall not in ("", "-", "?") else
                           t("banner.awall_no_policy") if sys_info.awall == "-" else
                           t("banner.awall_unreadable") if sys_info.awall == "?" else ""),
                    user=sys_info.user,
                    date=datetime.now().strftime("%d/%m/%Y %H:%M"),
                    labels={k: t(f"banner.{k}") for k in
                            ("system", "host", "kernel", "ufw", "firewalld",
                             "iptables", "nftables", "awall", "init", "user", "date")},
                )
                output.print_info(t("audit.starting"))
                from bob._python_support import deprecation_for
                _dep = deprecation_for(lang=i18n.current_lang())
                if _dep:
                    # v0.25.1 — step 2 of the 3.10 ladder: say it where the
                    # operator running 3.10 will read it.
                    output.print_info(t("audit.python_deprecated", running=_dep["running"],
                                        until=_dep["until"], next=_dep["next"]))
                output.print_info(t("audit.audit_profile", profile=active_profile.name))
                if config.check_only or config.skip_checks:
                    _active = [s for s in _ALL_SECTIONS if _se(s, config, active_profile)]
                    output.print_info(t("audit.running_checks", checks=", ".join(_active)))
                print()

            # Same translated string the terminal shows two lines above. It was
            # a literal, so a French audit's .log opened in English while the
            # screen said "Démarrage de l'audit" — the mixed-language content
            # v0.7.3 M-5 fixed for six field labels and missed here.
            report.write_finding("INFO", t("audit.starting"))
            # v0.16.4 — how long the audit took. Monotonic, so a clock
            # adjustment mid-run cannot produce a negative or absurd figure;
            # started here rather than at process entry so it measures the
            # audit and not argument parsing or the root check.
            _audit_started = _time.monotonic()
            network_context, public_ip = detect_network_context(offline=config.offline)

            result             = run_checks(config, t, engine, report, registry, network_context,
                                           profile=active_profile,
                                           prev_recurrence=prev_recurrence,
                                           user_config=user_config)
            network_context    = result.network_context
            snapshots          = result.snapshots
            ports_snapshot     = result.ports_snapshot
            stack_snapshot     = result.stack_snapshot
            net_snapshot       = result.net_snapshot
            hardening_snapshot = result.hardening_snapshot
            ipv6_snapshot      = result.ipv6_snapshot
            # v0.31.0 — what the report says of the network; the checks
            # keep scoring with network_context.
            shown_context      = shown_network_context(network_context,
                                                       ipv6_snapshot.has_global_ipv6)
            fw_active          = result.fw_active
            fw_policy          = result.fw_policy
            fw_backend         = result.fw_backend
            fw_unread          = result.fw_unread
            degraded_sections  = result.degraded_sections

            engine.finalize()
            from bob.domain_scores import apply_domain_score_override as _apply_dso
            _apply_dso(engine)

            # Posture escalation (v0.7.0) — lift the displayed risk level out
            # of LOW when the firewall is structurally broken even if the
            # weighted-average score stays high. See bob.scoring.ScoreEngine
            # docstring "posture escalation".
            # M-10 (v0.7.3): single source of truth via set_posture_from_engine.
            from bob.scoring import set_posture_from_engine
            set_posture_from_engine(engine, fw_active=fw_active)

            from bob.scoring import FindingLevel as _FL
            _active_keys = {
                f.key for f in engine.findings
                if f.key and f.level in (_FL.ALERT, _FL.WARN)
            }
            save_recurrence(update_recurrence(prev_recurrence, _active_keys))

            correlations = run_correlations(engine, t)

            # ---- Webhook notification (non-fatal) ----------------------------------
            _webhook_url = config.webhook_url or user_config.get_webhook_url()
            # v0.16.2 — say it. --offline legitimately suppresses the POST, but
            # suppressing it silently means an operator who asked for a delivery
            # gets nothing and no reason. The sibling path already announced it:
            # v0.11.1 M-2 taught --test-webhook to say "skipped: --offline is
            # set" and left the audit path mute.
            if _webhook_url and config.offline and not config.quiet and not _machine_mode:
                output.print_info(t("webhook.skipped_offline"))
            if _webhook_url and not config.offline:
                # Persist URL if supplied via CLI flag (keeps it for future runs)
                if config.webhook_url and config.webhook_url != user_config.get_webhook_url():
                    try:
                        user_config.set_webhook_url(config.webhook_url, t=t)
                    except ValueError:
                        pass  # invalid URL — will be caught by send_webhook below
                _webhook_fmt = config.webhook_format if config.webhook_format != "auto" \
                    else user_config.get_webhook_format()
                try:
                    from bob.webhook import redact_url_credentials, send_webhook
                    _status = send_webhook(
                        _webhook_url, engine, sys_info, VERSION,
                        fmt=_webhook_fmt,
                        t=t,
                        profile=getattr(active_profile, "name", "") or "server",
                        degraded_sections=degraded_sections,
                        scheduled_run=_scheduled_run,
                    )
                    if not config.quiet:
                        # T74 (v0.8.1): scrub embedded credentials before
                        # printing the URL to stdout + the on-disk .log
                        # report. Slack/Discord/Mattermost URLs frequently
                        # embed API tokens as user:pass.
                        _display_url = redact_url_credentials(_webhook_url)
                        output.print_info(f"Webhook: POST → {_display_url} [{_status}]")
                except Exception as _exc:  # noqa: BLE001
                    # T10 (v0.8.1): translate the "Warning: webhook failed" prefix.
                    # The exception message itself is already translated by
                    # send_webhook via the t threaded above.
                    # I-2 pass 7 (v0.8.1 audit): colon-space embedded in the
                    # locale value (FR ``"Avertissement : échec du webhook : "``,
                    # EN ``"Warning: webhook failed: "``). Pre-fix the hardcoded
                    # ``: `` after the FR value produced a visible double
                    # ``: `` mixed-style line.
                    print(f"{t('cli.error.webhook_failed_prefix')}{_exc}", file=sys.stderr)
            # ------------------------------------------------------------------------

            # B-119 (v0.57.0): captured here, before save_baseline writes
            # last_baseline.json — by the summary's time one of the two first-run
            # markers would already exist, so the hint would never show.
            first_run = is_first_run()
            curr_baseline = build_baseline(engine, ports_snapshot, snapshots,
                                           exhaustive=config.exhaustive,
                                           partial=bool(sections_left_out(config)),
                                           sections=sections_run(config, active_profile))
            save_baseline(curr_baseline)

            # v0.16.0 — always called, quiet handled inside.
            #
            # This sat inside `if not config.quiet:`, so `bob -q -d` wrote a
            # 440-line report with no [AUDIT SUMMARY] block at all: no score,
            # no risk level, no counts. The two flags are orthogonal — `-q` is
            # about stdout, `-d` is a file the operator explicitly asked for —
            # and display.py already states the rule this violated: "all print_*
            # calls are gated by config.quiet so bob -q produces empty stdout;
            # report.write_* calls always run so the .log file remains
            # complete". The gate is now where that sentence says it is.
            audit_seconds = _time.monotonic() - _audit_started
            print_audit_summary(engine, shown_context, public_ip, config, t, report, snapshots,
                                profile_name=active_profile.name,
                                prev_score=prev_baseline.score if prev_baseline else None,
                                fw_policy=fw_policy,
                                degraded_sections=degraded_sections,
                                audit_seconds=audit_seconds,
                                first_run=first_run)

            if not config.quiet:
                from bob.domain_scores import render_domain_scores
                _domain_scores = engine.domain_scores
                # v0.12.1: pass engine + profile so ALL domains are shown,
                # inactive ones annotated with the reason (not installed /
                # not assessed by profile / no action needed), still excluded
                # from the average.
                for _line in render_domain_scores(_domain_scores, t,
                                                  engine=engine, profile=active_profile,
                                                  config=config):
                    print(_line)
                print()
                _exposure = compute_exposure(engine, ports_snapshot, shown_context,
                                             fw_active, fw_policy, t,
                                             fw_backend=fw_backend,
                                             fw_unread=fw_unread)
                print_exposure(_exposure, t, output)
                if correlations:
                    print_correlations(correlations, t, output)
                if prev_baseline:
                    print()
                    display_delta(compute_delta(prev_baseline, curr_baseline), t, output)

            report.write_risk_context_section(
                section_title=t("sections.risk_context"),
                entries=build_risk_context_entries(snapshots, config.lang, t,
                                                   network_context=shown_context),
            )
            report.write_next_steps(
                [t("report.next_1"), t("report.next_2"), t("report.next_3")],
                title=t("report.next_steps_title"),
            )
            report.close()

            if engine.ignored_findings and not config.quiet:
                n = len(engine.ignored_findings)
                print()
                if config.show_ignored:
                    print(output._c.dim + t("ignored.header") + output._c.reset)
                    for _f in engine.ignored_findings:
                        output.print_ignored(_f.message)
                else:
                    output.print_ignored(t("ignored.summary", count=n))

            if config.fix:
                from bob.fixes import run_fixes
                run_fixes(engine, config, t)

            # I-4 (v0.7.0 Phase 2.1): history records the effective level
            # (matches what was displayed/JSON-emitted) AND the score-only
            # baseline as a separate field, so trend analysis can reach for
            # either view without re-parsing the audit context.
            _history_args = dict(
                score=engine.score,
                level=engine.effective_level.value,
                level_score_only=engine.level.value,
                # v0.28.0 — a --check / --skip run read part of the host: its
                # score is not a point of the trend.
                partial=bool(config.check_only or config.skip_checks),
                # v0.30.0 — the score's uncertainty, kept with it.
                upper_bound=engine.score_is_upper_bound,
                span=(engine.score_span if getattr(engine, "score_is_uncertain", False)
                      and not engine.score_is_upper_bound else None),
            )
            save_score(**_history_args)
            # v0.39.0 — the -d report gets its state beside it (the baseline
            # and this history line), for --manage-logs's comparison and
            # history blocks.
            if getattr(report, "path", None) is not None:
                from bob.breakdown import breakdown_state
                from bob.compare import save_report_state
                from bob.history import history_entry
                # v0.40.0 (B-032) — and the computation --breakdown prints.
                from bob.fixes import fix_state
                save_report_state(report.path, curr_baseline, history_entry(**_history_args),
                                  breakdown_state(engine), fix_state(engine.findings, config))
                # v0.43.0 (B-050) — the reports' ceiling, when one is set.
                from bob.manage_logs import apply_ceiling_after_report
                apply_ceiling_after_report(report.path, user_config, t)
            # v0.26.1 — a write refused under a redirected home is said, not
            # dropped: the baseline, history or report the user expects is missing.
            from bob.sysinfo import say_refused_redirects
            say_refused_redirects(t)

            # v0.16.0 — a bounded score cannot satisfy a target.
            #
            # `--target N` asks "is the score at least N?". When a check could
            # not read its input the score is a ceiling, so the honest answer
            # is "unknown", and a CI gate that reads unknown as pass is the
            # exact failure this release is about: an audit run without the
            # privileges it needs would go green. A gate fails closed.
            # v0.16.2 — reads score_is_uncertain, not score_is_upper_bound.
            # Making the bound honest meant a run whose blindness removed a
            # whole domain stopped being "bounded", and this gate would have
            # started passing it. The gate is about verifiability, not about
            # which direction the error points.
            if config.target > 0 and (
                engine.score < config.target or engine.score_is_uncertain
            ):
                _exit = EXIT_TARGET_MISSED
            elif engine.alert_count > 0:
                _exit = EXIT_ALERTS
            elif engine.warn_count > 0:
                _exit = EXIT_WARNINGS
            else:
                _exit = EXIT_OK
            # v0.53.0 (B-055 step 5, block A) — the scheduled audit mails its
            # own report, as the account it runs as (bob/cron/_mail.py).
            from bob.cron import _mail as _cron_mail
            _cron_mail.after_audit(report.path, _exit, t)

        # stdout restored by redirect_stdout — safe to print machine-readable output
        if config.json_mode:
            data = build_json_data(
                engine, sys_info, network_context, public_ip,
                snapshots, ports_snapshot,
                stack_snapshot, net_snapshot,
                full=config.json_full, version=VERSION,
                hardening_snapshot=hardening_snapshot,
                ipv6_snapshot=ipv6_snapshot,
                schema_version="3",
                profile=active_profile, config=config,
                degraded_sections=degraded_sections,
                audit_seconds=audit_seconds,
                scheduled_run=_scheduled_run,
            )
            print(_json.dumps(data, ensure_ascii=False, indent=2))

        if config.csv_mode:
            from bob.csv_output import build_csv_output
            print(build_csv_output(engine, sys_info), end="")

        if config.markdown_mode:
            from bob.markdown_output import build_markdown_output
            # M-4 (v0.7.2): pass the audit's bound translation function so
            # the export can be localised. The Markdown module accepts t=None
            # for backwards-compat with legacy callers / test mocks.
            print(build_markdown_output(engine, sys_info, t=t,
                                        profile=active_profile, config=config), end="")

        if config.html_mode:
            from bob.html_output import build_html_output
            # M-4 (v0.7.2): pass t + lang so the HTML report carries both
            # the localised strings and a correct <html lang="..."> attr.
            print(build_html_output(engine, sys_info, t=t, lang=config.lang,
                                    profile=active_profile, config=config), end="")

        # stdout restored — display post-audit views with full output (no quiet
        # filter). v0.15.3: this comment stated the contract since v0.9.0 but
        # only --breakdown implemented it. _silent_mode forces config.quiet =
        # True so the audit itself stays mute, and display_delta writes through
        # output.print_*, so --diff printed nothing at all — not on a change,
        # not on an unchanged system, never.
        #
        # Machine modes stay excluded: a human view printed after the JSON /
        # CSV / Markdown / HTML payload corrupts the stream its caller parses.
        # --diff was accidentally safe there while it was mute; --breakdown was
        # not, and emitted its table straight into `bob -j | jq`.
        if config.diff_mode and not _machine_mode:
            output.init(no_color=config.no_color, quiet=False)
            if not prev_baseline:
                print(t("compare.no_baseline_yet"))
            else:
                # v0.9.0 F-2: if the baseline came from an explicit
                # --diff=PATH AND the recorded hostname differs from the
                # current host, surface a one-line INFO so the operator
                # knows they are looking at a cross-machine compare.
                # ``hostname is None`` covers pre-v0.9.0 baselines (the
                # field didn't exist) — we stay silent in that case.
                if (
                    config.diff_baseline_path is not None
                    and prev_baseline.hostname
                ):
                    import socket as _sock
                    try:
                        _cur_host = _sock.gethostname()
                    except OSError:
                        _cur_host = ""
                    if _cur_host and prev_baseline.hostname != _cur_host:
                        print(t(
                            "compare.cross_machine_notice",
                            baseline_host=prev_baseline.hostname,
                            current_host=_cur_host,
                        ))
                _delta = compute_delta(prev_baseline, curr_baseline)
                display_delta(_delta, t, output)

        if config.breakdown_mode and not _machine_mode:
            output.init(no_color=config.no_color, quiet=False)
            from bob.breakdown import display_breakdown
            display_breakdown(engine, t, output)

        return _exit

    finally:
        if _devnull is not None:
            _devnull.close()


def _legacy_ignore_coverage(key: str, known: "set[str]") -> "list[str]":
    """The current keys a former name in ignore.yml still suppresses, or [].

    v0.25.1. ``ScoreEngine.apply`` honours two migration maps — the v0.10.0
    sub-check split (``SUBCHECK_RENAMES_V100``, a glob) and the v0.16.0 rename
    (``FINDING_RENAMES_V0160``) — so ``--ignore`` must not tell the operator
    that such a name matches nothing.
    """
    import fnmatch
    from bob._v0160_renames import FINDING_RENAMES_V0160
    from bob._v100_subcheck_renames import SUBCHECK_RENAMES_V100
    if key in SUBCHECK_RENAMES_V100:
        pattern = SUBCHECK_RENAMES_V100[key]
        return sorted(k for k in known if fnmatch.fnmatch(k, pattern))
    if key in FINDING_RENAMES_V0160:
        return [FINDING_RENAMES_V0160[key]]
    return []


def _known_finding_keys() -> "set[str]":
    """Every finding key BOB can emit, for validating an ignore entry.

    Read from EXPLAIN_KEYS, which the project already keeps exhaustive and
    guarded. Returns an empty set if that import fails, so a warning can never
    be the thing that breaks ``--ignore``.
    """
    try:
        from bob.explain import EXPLAIN_KEYS
        return set(EXPLAIN_KEYS)
    except Exception:      # pragma: no cover — defensive
        return set()


def main(argv=None) -> int:
    try:
        return _run(argv)
    except PermissionError as exc:
        print(str(exc), file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        # v0.14.1: Ctrl-C on a long audit dumped a raw Python traceback ending
        # in ``KeyboardInterrupt`` — noise on the most ordinary way to stop the
        # tool. 130 is the conventional shell code for SIGINT and is what the
        # process already returned; only the traceback was wrong.
        print(_t_or_hardcoded("cli.error.interrupted", "\n  Interrupted."),
              file=sys.stderr)
        return 130
    except Exception as exc:  # noqa: BLE001
        # M-6 (v0.6.1): one-line summary + traceback under BOB_DEBUG=1 so
        # bug reports are actionable. Without the hint, users get "Fatal
        # error: 'NoneType' object has no attribute 'X'" and no way to
        # diagnose. The env var keeps everyday output clean.
        # T60 (v0.8.1): translate the prefix + the BOB_DEBUG hint when i18n
        # is already initialised. ``_t_or_hardcoded`` falls back to the EN
        # baseline when the exception fires before init or init itself
        # failed — the user always sees a consistent message.
        # v0.8.3: ``os`` and ``traceback`` are already module-scope imports
        # (see top of file). Re-importing them inside this except clause
        # would shadow the module-level binding for the entire main() body
        # and turn earlier ``os.<x>`` references into UnboundLocalError —
        # see test_v083_main_scope_guard for the regression.
        # I-2 pass 7 (v0.8.1 audit): colon-space embedded in the locale
        # value so the FR rendering ships ``"Erreur fatale : "`` and the
        # hardcoded ``: `` after the prefix is dropped.
        fatal_prefix = _t_or_hardcoded("cli.error.fatal_prefix", "Fatal error: ")
        print(f"{fatal_prefix}{exc}", file=sys.stderr)
        if os.environ.get("BOB_DEBUG"):
            traceback.print_exc(file=sys.stderr)
        else:
            print(
                _t_or_hardcoded(
                    "cli.error.bob_debug_hint",
                    "  Set BOB_DEBUG=1 for full traceback.",
                ),
                file=sys.stderr,
            )
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
