"""
Fix mode UI for BOB.

Handles the --fix / --yes flow: displays actionable findings, prompts
the user to apply each fix, and runs the suggested commands.
"""

from __future__ import annotations

import os
import re
import shlex
import signal
import subprocess
import sys
import time
from pathlib import Path

from bob import output as _output
from bob._tty import safe_input


def _has_shell_ops(cmd: str) -> bool:
    """Return True if cmd contains shell operators requiring shell=True."""
    _SHELL_TOKENS = frozenset({"&&", "||", ";", "|", ">", ">>", "<", "&"})
    try:
        tokens = shlex.split(cmd)
    except ValueError:
        return True  # malformed quoting — treat as unsafe
    return any(tok in _SHELL_TOKENS or tok.startswith("`") or tok.startswith("$(")
               for tok in tokens)



def _print_unapplied(diag_items, manual_items, t, _c) -> None:
    """The two buckets BOB cannot act on, with their commands kept visible."""
    if diag_items:
        print()
        print(f"  {_c.yellow_bold}{t('fixes.diagnostic_items_title')}{_c.reset}")
        for msg, cmd, *_ in diag_items:
            print(f"  •  {msg}")
            print(f"     {_c.dim}ℹ {_c.reset}"
                  f"{_output.command(cmd.replace(chr(10), ' ').strip())}")
    if manual_items:
        print()
        print(f"  {_c.yellow_bold}{t('fixes.manual_items_title')}{_c.reset}")
        for msg, *_ in manual_items:
            print(f"  • {msg}")


#: Commands that need a human at a keyboard. `--fix --apply` runs everything
#: with stdin closed on a 30-second timeout, so an editor would hang there
#: until it was killed.
_INTERACTIVE = ("nano", "vim", "vi", "emacs", "editor", "$EDITOR")


#: Commands that can cut the operator off from the machine they are auditing.
#:
#: Measured on an Arch VM, v0.18.0 stress pass 4. `--fix --apply --yes` ran
#: `iptables -P INPUT DROP` and left the host with loopback broken and outbound
#: broken — and BOB then reported, in the same audit, that the loopback and
#: conntrack rules it needs were missing. It applied a policy whose
#: prerequisites it knows about and does not install.
#:
#: A default-deny policy is correct hardening and the wrong thing to do
#: unattended: on a remote host it ends the session that started it. The
#: command stays on screen with its explanation; BOB does not run it.
#: A rule that opens a port, and a command that turns a default-deny firewall
#: on. The first has to run before the second, or the second removes the
#: operator's way back in before the first can be typed.
_GRANTS_ACCESS = re.compile(r"(?<![\w-])ufw\s+(?:--force\s+)?allow(?![\w-])",
                            re.IGNORECASE)
_WITHDRAWS_ACCESS = re.compile(
    r"(?<![\w-])ufw\s+(?:--force\s+)?(?:enable|default\s+deny)(?![\w-])",
    re.IGNORECASE)

_LOCKOUT_COMMANDS = re.compile(
    # ip6tables and the -nft/-legacy variants cut the same access; the family
    # in the binary's name is not the point.
    r"(?<![\w-])ip6?tables(?:-nft|-legacy)?\s+.*-P\s+(?:INPUT|FORWARD)\s+DROP"
    r"|(?<![\w-])nft\s+.*policy\s+drop"
    # v0.34.0 — removing an account from a group (docker) can cut the
    # operator's own access: shown, never run unattended.
    r"|(?<![\w-])gpasswd\s+(?:-d|--delete)\s"
    # v0.45.1 (B-062) — the same removal as busybox writes it (Alpine).
    r"|(?<![\w-])del(?:group|user)\s",
    re.IGNORECASE,
)


def _can_apply_unattended(cmd: str) -> bool:
    """Whether BOB can actually run *cmd* itself, with nobody watching.

    This used to be asked at execution time, one command after the operator
    had already agreed to all of them — so the count above the prompt was a
    promise BOB could not keep. Twelve findings carried shell operators,
    including `ssh.password_auth`, the most consequential fix in the tool:
    BOB announced "2 automatic fix(es) available", said "2 will be applied
    automatically", and then applied `0 of 2`.

    Asking here instead makes the count true before consent is given. The
    execution-time refusal stays as a second barrier — a command reaching it
    now means these two disagree, which is worth failing on.
    """
    if _LOCKOUT_COMMANDS.search(cmd):
        return False
    if _has_shell_ops(cmd):
        return False
    try:
        argv = shlex.split(cmd)
    except ValueError:
        return False
    # Match on the basename so an absolute path is caught too.
    return not any(arg.rsplit("/", 1)[-1] in _INTERACTIVE for arg in argv)


#: v0.49.0 (B-060, decided by the user, 5 December 2026) — what may join the
#: steps of a command BOB runs without a shell: ``&&`` alone. Every other
#: operator, a brace, a variable, a command substitution, ``~`` or a pattern
#: needs a shell, and BOB never runs one.
_STEP_JOIN = "&&"
_NEEDS_SHELL = frozenset("|;&<>(){}")


def _shell_words(cmd: str) -> "list[list[tuple[str, str]]]":
    """*cmd*'s words as a shell splits them, each character with the quote it
    stands in: ``""`` (none), ``"'"`` or ``'"'``; a backslash outside single
    quotes makes the next character quoted (``"\\"``)."""
    words: "list[list[tuple[str, str]]]" = []
    word: "list[tuple[str, str]]" = []
    quote, i = "", 0
    while i < len(cmd):
        c = cmd[i]
        if quote == "'":
            if c == "'":
                quote = ""
            else:
                word.append((c, "'"))
        elif c == "\\" and quote == '"' and cmd[i + 1:i + 2] not in ('$', '`', '"', '\\', '\n'):
            word.append(("\\", '"'))                # in double quotes, a backslash before
                                                    # anything else is itself (bash)
        elif c == "\\" and i + 1 < len(cmd):
            i += 1
            if cmd[i] == "\n" and not quote:      # a shell joins the lines: not BOB
                words += [word, [("\n", "")]] if word else [[("\n", "")]]
                word = []
            else:
                word.append((cmd[i], "\\"))           # escaped: the character itself
        elif quote == '"':
            if c == '"':
                quote = ""
            else:
                word.append((c, '"'))
        elif c in "'\"":
            quote = c
            word.append(("", c))                # an empty quoted word is still a word
        elif c.isspace():
            if word:
                words.append(word)
            word = []
            if c == "\n":                          # a line break ends a command
                words.append([("\n", "")])
        else:
            word.append((c, ""))
        i += 1
    if word:
        words.append(word)
    return [[(c, q) for c, q in w if c] or [("", "'")] for w in words]


#: The characters shlex (punctuation_chars) groups into operator tokens.
_SHLEX_OPERATORS = frozenset("();<>|&")


def _bash_args(words: "list[list[tuple[str, str]]]") -> "list[str]":
    """The arguments bash would pass for these words, the operators left out:
    each word cut at its unquoted operators (``a&&b`` is ``a``, ``b``)."""
    out: "list[str]" = []
    for w in words:
        piece, started = "", False
        for c, q in w:
            if q == "" and c in _SHLEX_OPERATORS:
                if started:
                    out.append(piece)
                piece, started = "", False
            else:
                piece, started = piece + c, True
        if started:
            out.append(piece)
    return out


#: v0.49.0 (external review n° 2, measured against bash 5.2, 6 December 2026)
#: — a step's first word bash reads itself, not as a program on PATH: an
#: assignment ("VAR=value p" runs p, VAR in its environment), a reserved word
#: ("! p", "time p", "if", "[["…), a builtin ("exec p", "cd", "echo": bash's
#: own, not the file). BOB would have run that word as a program: not run.
_BASH_RESERVED = frozenset("! [[ ]] case coproc do done elif else esac fi for function if in select "
                           "then time until while { }".split())
_BASH_BUILTINS = frozenset(". : [ alias bg bind break builtin caller cd command compgen complete compopt "
                           "continue declare dirs disown echo enable eval exec exit export false fc fg "
                           "getopts hash help history jobs kill let local logout mapfile popd printf pushd "
                           "pwd read readarray readonly return set shift shopt source suspend test times "
                           "trap true type typeset ulimit umask unalias unset wait".split())
_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(\[[^]]*\])?\+?=")


def _bash_reads_first(word: str) -> bool:
    """Whether bash reads *word*, first of a step, itself (see above)."""
    return word in _BASH_RESERVED or word in _BASH_BUILTINS or bool(_ASSIGNMENT.match(word))


def _expands(words: "list[list[tuple[str, str]]]") -> bool:
    """v0.49.0 (Mint bench, 5 December 2026) — whether a shell would expand a
    part of these words: ``$`` or a backquote outside single quotes; outside
    any quote, ``*`` or ``?``, a ``[…]`` pattern, a brace list (``{a,b}``,
    ``{1..3}``), or a ``~`` starting a word or following ``=`` or ``:``. A
    quoted ``$`` or ``*`` is the character itself: ``sed '/^x*$/d'`` runs as
    it is written (it was refused, the reason said false)."""
    for w in words:
        bare = "".join(c if q == "" else "\0" for c, q in w)
        if any(c in "$`" and q in ("", '"') for c, q in w):
            return True
        if any(c in "*?" for c in bare) or re.search(r"\[[^\]]*\]", bare):
            return True
        # External review n° 2 (6 December 2026), measured: a nested list
        # ("{a{b},c}" → a{b} c) went through as written; any "," or ".."
        # between an unquoted "{" and a later "}" is taken for a list.
        if re.search(r"\{.*(,|\.\.).*\}", bare) or re.search(r"(^|[=:])~", bare):
            return True
    return False


def plan(cmd: str) -> "tuple[list[list[str]], str]":
    """*cmd* as the steps BOB can run without a shell — ``(steps, "")`` — or
    no step and why: ``access`` (a command that can cut the access, the
    firewall included), ``interactive`` (an editor), ``quoting``, ``shell``
    (an operator other than ``&&``, a brace, a comment, a line break, a first word
    bash reads itself: an assignment, a reserved word, a builtin), ``expansion``
    (what :func:`_expands` finds a shell would expand)."""
    if _LOCKOUT_COMMANDS.search(cmd) or re.search(r"(?<![\w-])ufw(?![\w-])", cmd):
        return [], "access"
    try:
        lex = shlex.shlex(cmd, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        # Mint bench, 5 December 2026 — shlex took a "#" inside a word for a
        # comment ("echo a#b c" read as echo a); a shell keeps it. A word
        # *starting* with an unquoted "#" is the shell's comment: said below.
        lex.commenters = ""
        tokens = list(lex)
    except ValueError:
        return [], "quoting"
    words = _shell_words(cmd)
    # Before 0.49.0's release (self-review, 5 December 2026) — shlex took a
    # line break for a blank: "df -h /\nlsblk -f" read as one command.
    if any(w and w[0] in (("#", ""), ("\n", "")) for w in words):
        return [], "shell"
    # External review of 0.49.0 (5 December 2026), measured against bash: shlex
    # gives a quoted or escaped "&&" ('&&', "&&", \&\&) the operator's token
    # (the command was cut there), and in double quotes keeps the backslash of
    # "\$" and "\`", which bash drops. BOB runs shlex's words only where they
    # are bash's own, word for word; when the two readings differ, it does not.
    if [tok for tok in tokens if not (tok and set(tok) <= _SHLEX_OPERATORS)] != _bash_args(words):
        return [], "quoting"
    steps: "list[list[str]]" = [[]]
    for tok in tokens:
        if tok == _STEP_JOIN:
            steps.append([])
        elif tok in ("{", "}") or (tok and set(tok) <= _NEEDS_SHELL):
            return [], "shell"
        else:
            steps[-1].append(tok)
    if not tokens or any(not step for step in steps):
        return [], "shell"
    if any(_bash_reads_first(step[0]) for step in steps):
        return [], "shell"
    if _expands(words):
        return [], "expansion"
    if any(arg.rsplit("/", 1)[-1] in _INTERACTIVE for step in steps for arg in step):
        return [], "interactive"
    return steps, ""


#: Package transactions are the one class of fix BOB proposes that
#: legitimately runs for minutes rather than seconds: a mirror to reach, an
#: archive to unpack, maintainer scripts to run. Thirty seconds was never a
#: budget for them, it was a budget for `ufw delete`.
_PACKAGE_TOOLS = frozenset({
    "apt", "apt-get", "aptitude", "dpkg", "dpkg-reconfigure",
    "dnf", "dnf5", "yum", "rpm", "zypper", "pacman", "apk",
    "snap", "flatpak", "unattended-upgrade", "unattended-upgrades",
})

_TIMEOUT_DEFAULT = 30
#: v0.20.1 — 900 s (15 min) was still too short. A fresh Linux Mint 22.3 on a
#: mechanical 5400 rpm disk took ~25 min to `apt-get upgrade` 468 packages, so
#: `--fix --apply` on the security-updates finding stopped a healthy upgrade
#: half-way (the graceful SIGTERM+grace stop below keeps it recoverable, but the
#: operator has to re-run). One hour covers a large upgrade on a slow disk; a
#: transaction still running past it is genuinely stuck and the stop is right.
_TIMEOUT_PACKAGE = 3600

#: How long a stopped process tree gets to unwind after SIGTERM before BOB
#: escalates. dpkg uses the window to finish the item it is on.
_TERM_GRACE = 15


def _timeout_for(argv) -> int:
    """Seconds *argv* is allowed to take.

    Matches on the basename of every argument, so `sudo /usr/bin/apt-get`
    and a bare `apt-get` land in the same bucket.
    """
    if any(arg.rsplit("/", 1)[-1] in _PACKAGE_TOOLS for arg in argv):
        return _TIMEOUT_PACKAGE
    return _TIMEOUT_DEFAULT


def _stop_tree(proc) -> None:
    """Stop the whole process group *proc* leads, SIGTERM then SIGKILL."""
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(proc.pid, sig)
        except OSError:
            # Already gone, or owned by root while BOB runs unprivileged —
            # either way there is nothing more BOB can do about it.
            break
        try:
            proc.communicate(timeout=_TERM_GRACE)
            return
        except subprocess.TimeoutExpired:
            continue
    try:
        proc.communicate(timeout=_TERM_GRACE)
    except subprocess.TimeoutExpired:
        pass


def apply_native_for_caller(action: dict):
    """v0.45.0 (B-055 step 3, decided with the user, 28 November 2026) — the
    root collector's side of a sysctl fix asked by the split's child: carried
    out only if the account behind sudo or doas may run anything as root (its
    rules, as ``sudo -l`` lists them); reduced to BOB, or rules that cannot be
    read: refused — a kernel change is not made on a guess. The account is
    read here, in root's own environment, never sent by the child."""
    from bob import i18n, team
    from bob.sysinfo import invoking_user_name
    account = invoking_user_name()
    if not account or team.full_sudo(account) is not True:
        from bob._privilege import privilege_prefix
        # Measured on the real Alpine: the text said "its sudo rules" there.
        return "failed", None, i18n.t("fixes.native_refused", account=account or "?",
                                      tool=privilege_prefix()).encode()
    return _apply_native(action)


def _in_child() -> bool:
    from bob import _collector
    return _collector.in_child()


def _print_yes_warning(count: int, t, _c) -> None:
    """v0.46.0 (B-065, user, 4 December 2026) — the warning of
    ``--fix --apply -y``, in place of the 0.17 banner that only said the fixes
    would be applied automatically. In the split's child each command goes
    through the person's own sudo or doas, which -y does not get round;
    without an account behind root (a root login, a cron job) they run
    directly, and the sentence does not name a sudo that is not there."""
    import shutil
    import textwrap
    width = max(60, min(100, shutil.get_terminal_size((100, 24)).columns)) - 5
    bypass = "fixes.yes_not_bypassed" if _in_child() else "fixes.yes_not_bypassed_direct"
    texts = [t("fixes.auto_mode_banner", count=count)]
    texts += [t(key) for key in ("fixes.yes_lost", "fixes.yes_risk", "fixes.yes_avoid", bypass)]
    for number, text in enumerate(texts):
        for i, line in enumerate(textwrap.wrap(text, width) or [""]):
            if number == 0 and i == 0:
                print(f"{_c.yellow_bold}  ⚠  {line}{_c.reset}")
            else:
                print(f"{_c.yellow}     {line}{_c.reset}")
    print()


def _through_privilege(argv: "list[str]") -> "list[str]":
    """v0.45.0 (B-055 step 3) — in the split's child, a command runs through
    the person's own sudo or doas, non-interactively (``-n``: the password was
    asked once, before the first command); a command BOB wrote without the
    prefix gets the host's."""
    if not argv:
        return argv
    from bob._privilege import privilege_prefix
    tool = argv[0].rsplit("/", 1)[-1]
    if tool not in _PRIVILEGE:
        tool = privilege_prefix()
        argv = [tool, "--", *argv]
    # doas: no -n — measured on the real Alpine 3.24.2 (doas 6.8.2), after a
    # successful doas, "doas -n" was refused everywhere ("Authentication
    # required"), persist or not: doas asks for each command (decided with the
    # user, 29 November 2026).
    if tool == "doas":
        return list(argv)
    return [argv[0], "-n", *argv[1:]] if argv[1:2] != ["-n"] else list(argv)


def _authenticate(t) -> None:
    """Once, before the first command, in the foreground: sudo asks for the
    password on the terminal (measured on the real Fedora 44: the ticket then
    serves ``sudo -n`` in the same session, in a process group of its own —
    not in a new session). Without a terminal: nothing asked, each command
    then says what sudo said."""
    from bob._privilege import privilege_prefix
    tool = privilege_prefix()
    if tool == "doas":
        print(f"  {t('fixes.doas_each')}")
        return
    if tool != "sudo" or not sys.stdin.isatty():
        return
    print(f"  {t('fixes.sudo_once')}")
    subprocess.run([tool, "-v"])


def _run_fix_command(argv, timeout):
    """Run *argv* to completion, or stop its whole process tree trying.

    Returns ``(status, returncode, stderr)`` with *status* one of ``"ok"``,
    ``"failed"`` or ``"timeout"``.

    `subprocess.run(timeout=…)` kills the direct child and nothing below it.
    Every package fix BOB proposes is `sudo apt-get …`, so the direct child
    is *sudo*: killing it orphans the `apt-get` underneath, which carries on
    unwatched. Measured on a Debian 13 VM — BOB printed `0 of 1 fix(es)
    applied` while `apt-get upgrade -y` was still mid-`dpkg --configure`,
    holding the apt lock, with BOB already gone.

    `start_new_session=True` makes the child a process-group leader, so the
    timeout can signal the group and actually stop what BOB started.
    """
    # v0.45.0 — in the split's child, a process group of its own in the same
    # session: a new session has no terminal, and sudo's ticket is the
    # terminal's (measured). SIGTERM to the group is relayed by sudo to the
    # command (measured: nothing left).
    if not _in_child():
        group = {"start_new_session": True}
    elif argv and argv[0].rsplit("/", 1)[-1] == "doas":
        group = {}      # in BOB's foreground group: doas reads the terminal for each command
    else:
        group = {"process_group": 0}
    proc = subprocess.Popen(
        argv, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        **group,
    )
    try:
        _, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _stop_tree(proc)
        return "timeout", None, b""
    return ("ok" if proc.returncode == 0 else "failed"), proc.returncode, stderr


#: v0.38.0 — a command whose exit status does not prove its effect. `ufw
#: enable` asked "Proceed with operation (y|n)?" under SSH, read no answer on
#: the closed stdin, printed "Aborted", exited 0 and stayed inactive; BOB said
#: "✔ Applied" (measured, Linux Mint 22.3, ufw 0.36.2, 14 November 2026).
#: `--force` (0.37.0) removed that case; this removes the class: after an
#: enable that exited 0, BOB asks ufw itself.
_UFW_ENABLE = re.compile(r"(?<![\w-])ufw\s+(?:--force\s+)?enable(?![\w-])", re.IGNORECASE)
_PRIVILEGE = ("sudo", "doas")


def _ufw_read_back(argv) -> "bool | None":
    """Whether ufw now says it is active: True, False, or None (not read).

    Asked with the same privilege tool the fix used, non-interactively: the
    fix has just authenticated, and a prompt here would hang on closed stdin.
    Only an explicit "Status: active" / "Status: inactive" counts — anything
    else (no answer, a refusal, a translated line) is not a reading.
    """
    from bob.checks._run import run_result

    tool = argv[0] if argv else ""
    prefix = [tool, "-n"] if tool.rsplit("/", 1)[-1] in _PRIVILEGE else []
    res = run_result(*prefix, "ufw", "status", timeout=_TIMEOUT_DEFAULT)
    if not res.ok:
        return None
    if re.search(r"^Status:\s+active\s*$", res.stdout, re.MULTILINE):
        return True
    if re.search(r"^Status:\s+inactive\s*$", res.stdout, re.MULTILINE):
        return False
    return None


def _apply_native(action: dict):
    """Carry out a structured fix in BOB's own code, and report it like a run.

    Returns the same ``(status, code, stderr)`` triple the subprocess path
    does, so the loop that prints the outcome does not need to know which path
    ran. A fix that took effect but could not be persisted reports as failed
    with the reason attached: live-but-not-persisted reverts at the next boot,
    and calling it applied would be the exact class of lie v0.17.1 spent a
    release removing.
    """
    from bob._sysctl_apply import apply_sysctl

    if action.get("kind") != "sysctl":
        return "failed", None, b"unknown fix action"
    if "params" in action:
        # v0.31.0 — a knob the kernel reads per interface: every value set and
        # read back, conf/all and conf/default persisted; the first failure
        # stops, and is the outcome.
        for item in action["params"]:
            conf = item.get("conf") or None
            result = apply_sysctl(item.get("param", ""), Path(conf) if conf else None)
            if not result.applied or (conf and not result.persisted):
                return "failed", None, (result.reason or "not applied").encode()
        return "ok", 0, b""
    result = apply_sysctl(action.get("param", ""),
                          Path(action.get("conf", "/etc/sysctl.d/99-hardening.conf")))
    if result.applied and result.persisted:
        return "ok", 0, b""
    return "failed", None, result.reason.encode()


def _journal_reason(exc, t) -> str:
    """Why the journal of --fix --apply could not be written, in words."""
    from bob.fix_journal import FixJournalError
    if isinstance(exc, FixJournalError):
        return t(f"fix_journal.err.{exc.key}", **exc.vars)
    return exc.strerror or str(exc)


def _journal_finish(fix_journal, entry_id, status, rc, err, seconds, t) -> None:
    """The outcome in the journal; a failure to write it is said, and the
    entry stays "started" — never silently lost, never blocking."""
    try:
        fix_journal.finish(entry_id, status=status, rc=rc, error=err, seconds=round(seconds, 3))
    except (fix_journal.FixJournalError, OSError) as exc:
        print(f"  ⚠ {t('fixes.journal_finish_failed', reason=_journal_reason(exc, t))}")


def fix_items(findings, config):
    """The three buckets of :func:`run_fixes` — ``(auto, diag, manual)`` — for
    *findings*, under *config*'s ``--check``. v0.49.0 (B-063): drawn out of
    run_fixes, word for word, so that the state written beside a report lists
    the very fixes ``--fix --apply`` would offer, for --bob-tui's audit screen."""
    # v0.18.1: --fix honours --check. An always-on context section (firewall,
    # services, ports) still runs and displays under a narrowed --check, but
    # its fixes are not applied unless it was one of the sections the operator
    # selected. Measured: `--check=raspberry_pi --fix --apply` also ran
    # `apt install -y ufw` from the always-on firewall section. Matching is the
    # same prefix rule --check uses elsewhere (a token matches a section it
    # equals or prefixes), and an untagged finding — only synthetic ones — is
    # never filtered out.
    check_only = getattr(config, "check_only", None)
    if check_only:
        def _selected(f) -> bool:
            return (not f.section
                    or any(f.section == tok or f.section.startswith(tok)
                           for tok in check_only))
        findings = [f for f in findings if _selected(f)]
    actionable   = [f for f in findings if f.nature == "action"]
    # v0.18.0: a finding carrying a `fix_action` is applicable whatever its
    # displayed command looks like. The sysctl fixes (thirteen in v0.18.0) read as shell
    # one-liners because that is how a human writes a two-step change; BOB
    # applies them through its own code instead — see bob/_sysctl_apply.py.
    # v0.40.0 — the finding's key travels with its command, for the journal.
    auto_items   = [(f.message, f.cmd, f.fix_action, f.key) for f in actionable
                    if f.cmd and f.cmd_type == "fix"
                    and (f.fix_action or _can_apply_unattended(f.cmd))]
    # v0.49.0 (external review n° 2, 6 December 2026) — each item keeps its
    # finding's key and command type: they were found again by (message,
    # command), and two findings saying the same took the last one's.
    diag_items   = [(f.message, f.cmd, f.key, f.cmd_type) for f in actionable
                    if f.cmd and not (f.cmd_type == "fix"
                                      and (f.fix_action
                                           or _can_apply_unattended(f.cmd)))]
    manual_items = [(f.message, f.key) for f in actionable if not f.cmd]
    return auto_items, diag_items, manual_items


def _diag_kind(cmd: str, cmd_type: str) -> str:
    """v0.49.0 (B-060) — a command --fix --apply does not run, as BOB can run
    it once asked: ``read`` (a diagnostic, its steps run as they are),
    ``steps`` (a change made of plain steps, run by ``--fix-only`` one step
    after the other), or ``diag`` (not run, :func:`plan` says why)."""
    steps, why = plan(cmd)
    if why or not steps:
        return "diag"
    return "read" if cmd_type == "check" else "steps"


def fix_state(findings, config) -> "list[dict]":
    """v0.49.0 (B-063) — the fixes of an audit as its report's state keeps
    them: ``key``, ``message``, ``cmd`` and ``kind`` — ``auto`` (what
    ``--fix --apply`` runs once asked), ``steps`` (a change ``--fix-only``
    runs step by step), ``read`` (a diagnostic the screen runs), ``diag`` (a
    command not run, its reason said) or ``manual`` (no command). The same
    buckets as :func:`run_fixes`, through :func:`fix_items`."""
    auto, diag, manual = fix_items(findings, config)
    entries = [{"key": k or "", "message": m, "cmd": c, "kind": "auto"} for m, c, _a, k in auto]
    entries += [{"key": k or "", "message": m, "cmd": c,
                 "kind": _diag_kind(c, ct or "fix")} for m, c, k, ct in diag]
    entries += [{"key": k or "", "message": m, "cmd": "", "kind": "manual"} for m, k in manual]
    return entries


def run_fixes(engine, config, t) -> None:
    """Display and optionally apply automatic fixes.

    Three buckets, and until v0.16.4 there were two. ``cmd_type`` says whether
    a command remediates (``"fix"``) or only diagnoses (``"check"`` — its own
    docstring: *read-only diagnostic commands that do not change state*), and
    this function never read it. It selected on ``nature`` alone, so six
    findings whose command is a diagnostic were counted as automatic fixes,
    executed, and reported as ``✔ Applied``: four SMART alerts answered with
    ``smartctl -a``, a full partition answered with ``du``, and "no fail2ban
    jails" answered with ``fail2ban-client status``. The disk was still dying
    and the operator had been told it was fixed.

    Their classification was right and is unchanged — a failing disk *is* an
    action, and ``smartctl -a`` *is* a diagnostic. What was wrong is that
    ``nature`` was doing two jobs at once, "the operator must act" and "put it
    in the fix list". Reading ``cmd_type`` gives the second job back to the
    field that was written for it.

    The third bucket exists because dropping them from ``auto_items`` alone
    would have removed them from the screen entirely: ``manual_items`` holds
    findings with *no* command. Visible but mislabelled was bad; invisible
    would have been worse.
    """
    findings = engine.findings
    # v0.49.0 (B-063, decided with the user, 5 December 2026) — --fix-only:
    # the fixes chosen on --bob-tui's audit screen, by their finding's key,
    # out of an audit made afresh; a key this audit no longer finds is said.
    only = (config.fix_only if hasattr(config, "fix_only") else None) or []
    absent = [k for k in only if k not in {f.key for f in findings}]
    if only:
        findings = [f for f in findings if f.key in only]
    auto_items, diag_items, manual_items = fix_items(findings, config)
    # v0.49.0 (B-060, decided by the user, 5 December 2026) — a change BOB
    # would not run whole (its steps joined by &&), named by --fix-only, runs
    # step by step: each step a command of its own, asked and journaled; a
    # step not applied stops the ones after it. Never under -y.
    # v0.49.0 (external review n° 2, then measured, 6 December 2026) — a step
    # waits for its own step before it, the very item: it waited for the last
    # command applied to read as that step, and two fixes starting with the
    # same step (or one step written twice) ran a step whose own was declined.
    step_prev: "dict[int, tuple]" = {}      # id(step item) → the step item before it
    applied_items: "set[int]" = set()
    # Mint bench, 5 December 2026 — the box said "2 automatic fix(es)" over
    # one fix in two steps, and "0 of 2 fix(es) applied" after it: a step is a
    # command, not a fix. The fixes are counted; the steps are said under it.
    stepped, step_items = 0, 0
    if only and not config.yes:
        kept = []
        for msg, cmd, key, ctype in diag_items:
            steps, why = plan(cmd)
            if why or ctype == "check":
                kept.append((msg, cmd, key, ctype))
                continue
            prev = None
            for n, step in enumerate(steps, 1):
                item = (t("fixes.step", message=msg, n=n, total=len(steps)), shlex.join(step), None, key or "")
                if prev is not None:
                    step_prev[id(item)] = prev
                auto_items.append(item)
                prev = item
            stepped, step_items = stepped + 1, step_items + len(steps)
        diag_items = kept

    _c = _output._c
    W = 62
    print()
    print(f"{_c.blue_bold}╔{'═'*(W-2)}╗{_c.reset}")
    label = t("fixes.title")
    pad = W - 6 - len(label)
    print(f"{_c.blue_bold}║{_c.reset}  {_c.bold}{label}{_c.reset}{' '*max(0,pad)}  {_c.blue_bold}║{_c.reset}")
    print(f"{_c.blue_bold}╠{'═'*(W-2)}╣{_c.reset}")

    if not auto_items and not diag_items and not manual_items:
        none_msg = t("fixes.none")
        pad = W - 6 - len(none_msg)
        print(f"{_c.blue_bold}║{_c.reset}    {none_msg}{' '*max(0,pad)}{_c.blue_bold}║{_c.reset}")
    else:
        # "0 automatic fix(es) available" over a list of urgent findings reads
        # as "nothing to do here" to anyone skimming. When BOB can apply none
        # of them, the header says what is actually true: they need a human.
        if auto_items:
            count_msg = t("fixes.count", count=len(auto_items) - step_items + stepped)
            mark = "✔"
        else:
            count_msg = t("fixes.count_manual_only",
                          count=len(diag_items) + len(manual_items))
            mark = "⚠"
        pad = W - 9 - len(count_msg)
        print(f"{_c.blue_bold}║{_c.reset}    {mark}  {count_msg}{' '*max(0,pad)}{_c.blue_bold}║{_c.reset}")
    print(f"{_c.blue_bold}╚{'═'*(W-2)}╝{_c.reset}")
    if absent:
        print(f"  ℹ {t('fixes.only_absent', keys=', '.join(absent))}")
    if step_items:
        print(f"  ℹ {t('fixes.steps_note', count=stepped, steps=step_items)}")

    if not auto_items and not diag_items and not manual_items:
        return

    # Sort ufw delete commands descending to avoid renumbering
    _UFW_DELETE_RE = re.compile(r"^(?:(?:sudo|doas)\s+)?ufw\s+.*--force\s+delete\s+\d+$")
    ufw_deletes = [it for it in auto_items if _UFW_DELETE_RE.search(it[1])]
    others      = [it for it in auto_items if not _UFW_DELETE_RE.search(it[1])]

    def sort_key(item):
        match = re.search(r"delete (\d+)$", item[1])
        return int(match.group(1)) if match else 0

    # v0.18.0: a rule that grants access runs before one that withdraws it.
    # Measured on an Arch VM with sshd listening, BOB offered — in this order —
    # `ufw enable`, `ufw allow 22`, `ufw enable`. Applied unattended on a
    # remote host, the first line ends the session and the second never reaches
    # anyone. BOB already knew to allow the port; it simply did it second.
    def access_phase(item) -> int:
        cmd = item[1]
        if _GRANTS_ACCESS.search(cmd):
            return 0
        if _WITHDRAWS_ACCESS.search(cmd):
            return 2
        return 1

    others = sorted(others, key=access_phase)
    sorted_items = sorted(ufw_deletes, key=sort_key, reverse=True) + others

    # ── Dry-run preview (--fix without --apply) ─────────────────────────────
    if not getattr(config, "apply", False):
        print()
        _output.print_dim(t('fixes.dry_run_hint',
                            cmd=_output.command('--fix --apply')))
        print()
        for msg, cmd, _action, _key in sorted_items:
            safe_cmd = cmd.replace("\n", " ").strip()
            print(f"  ✖  {msg}")
            # The whole point of this screen is the commands; they are the
            # canonical place to copy from, so they wear the convention.
            print(f"     {_c.dim}→ {_c.reset}{_output.command(safe_cmd)}")
            print()
        _print_unapplied(diag_items, manual_items, t, _c)
        return

    # ── Apply mode (--fix --apply) ───────────────────────────────────────────
    # v0.46.0 (B-065) — with -y, what is given up is said before the first
    # command: what is lost, the risk, how to avoid it, what -y does not get
    # round. Nothing is asked: a script that passes -y keeps running.
    if config.yes and sorted_items:
        _print_yes_warning(len(sorted_items), t, _c)

    # v0.40.0 (B-031) — no command runs without its entry in the journal of
    # --fix --apply: the journal is asked first, and a journal that cannot be
    # written stops everything before the first command.
    from bob import fix_journal
    if sorted_items:
        try:
            fix_journal.check_writable()
        except (fix_journal.FixJournalError, OSError) as exc:
            print(f"  {_c.red_bold}✖ {t('fixes.journal_unwritable', path=fix_journal.path(), reason=_journal_reason(exc, t))}{_c.reset}")
            print()
            _print_unapplied(diag_items, manual_items, t, _c)
            return

    applied_cmds = []
    unknown_cmds = []
    skipped_cmds = 0
    journal_entries = 0
    if sorted_items and _in_child():
        _authenticate(t)

    print()
    for item in sorted_items:
        msg, cmd, action, key = item
        safe_cmd = cmd.replace("\n", " ").strip()
        print(f"  ✖  {msg}")
        print(f"  → {_output.command(safe_cmd)}")
        before = step_prev.get(id(item))
        if before is not None and id(before) not in applied_items:
            print(f"  ✖ {t('fixes.step_skipped')}")       # the step before it was not applied
            skipped_cmds += 1
            print()
            continue
        if config.yes:
            answer = "y"
        else:
            answer = safe_input(f"  {t('fixes.apply_prompt')} ").strip().lower()

        if answer == "y":
            # v0.18.0: the native path runs no command, so the shell-operator
            # barrier below does not apply to it. That barrier stays exactly
            # where it is for everything else — v0.16.4 put it there so that a
            # command reaching execution after the selection filter let it
            # through is a disagreement worth failing on, and it caught this
            # very change the first time round.
            if _has_shell_ops(cmd) and not action:
                print(f"  ✖ {t('fixes.manual')} ({t('fixes.skipped_unsafe_shell')})")
                skipped_cmds += 1
                print()
                continue
            try:
                argv = None if action else shlex.split(cmd)
            except ValueError as exc:
                print(f"  ✖ {t('fixes.manual')} ({type(exc).__name__})")
                skipped_cmds += 1
                print()
                continue
            # v0.43.0 (B-045) — each command needs the score domain of its
            # finding (fix:<domain>); outside the declared perimeter it is
            # said and asked again, whatever -y says (bob/team.py).
            from bob import team as _team
            if not _team.gate(_team.fix_attribute(key), "fix", t):
                skipped_cmds += 1
                print()
                continue
            # Written before the command starts: a command during which BOB
            # dies (the firewall fix that cuts its SSH session) still shows.
            try:
                entry_id = fix_journal.start(finding=key or "", message=msg, command=cmd,
                                             how="native" if action else "shell", action=action,
                                             unasked=bool(config.yes))
                journal_entries += 1
            except (fix_journal.FixJournalError, OSError) as exc:
                print(f"  ✖ {t('fixes.journal_start_failed', reason=_journal_reason(exc, t))}")
                skipped_cmds += 1
                print()
                continue
            started = time.monotonic()
            try:
                if action:
                    status, rc, err = _apply_native(action)
                else:
                    timeout = _timeout_for(argv)
                    run_argv = _through_privilege(argv) if _in_child() else argv
                    status, rc, err = _run_fix_command(run_argv, timeout)
                    if status == "ok" and _UFW_ENABLE.search(cmd):
                        state = _ufw_read_back(argv)
                        if state is False:
                            status, err = "failed", t("fixes.ufw_still_inactive").encode()
                        elif state is None:
                            status = "unconfirmed"
            except (OSError, ValueError) as exc:
                _journal_finish(fix_journal, entry_id, "failed", None,
                                f"{type(exc).__name__}: {exc}", time.monotonic() - started, t)
                print(f"  ✖ {t('fixes.manual')} ({type(exc).__name__})")
                skipped_cmds += 1
                print()
                continue
            _journal_finish(fix_journal, entry_id, status, rc, err, time.monotonic() - started, t)
            if status == "ok":
                print(f"  ✔ {t('fixes.applied')}")
                applied_cmds.append(cmd)
                applied_items.add(id(item))
            elif status == "unconfirmed":
                # It ran and exited 0, but the effect could not be read
                # back: neither applied nor failed.
                print(f"  ⚠ {t('fixes.ufw_unconfirmed')}")
                unknown_cmds.append(cmd)
            elif status == "timeout":
                # Not "not applied" — BOB stopped waiting on a command it
                # had already started, so the system may be halfway
                # through the change. Telling the operator to "apply the
                # command manually" here would be advice to run a second
                # package transaction over the wreck of the first.
                print(f"  ⚠ {t('fixes.timed_out', seconds=timeout)}")
                unknown_cmds.append(cmd)
            else:
                stderr = err.decode(errors="replace").strip()
                detail = f" — {stderr}" if stderr else ""
                print(f"  ✖ {t('fixes.manual')} (exit {rc}{detail})")
        else:
            print(f"  ✖ {t('fixes.manual')}")
            skipped_cmds += 1
        print()

    # "0 of 0 fix(es) applied." under a list BOB never intended to run is
    # noise that reads like a failure.
    if sorted_items:
        done = "fixes.done_summary_commands" if step_items else "fixes.done_summary"
        print(f"  {t(done, applied=len(applied_cmds), total=len(sorted_items))}")
    if journal_entries:
        print(f"  {_c.dim}{t('fixes.journal_written', count=journal_entries, path=fix_journal.path())}{_c.reset}")

    # A command BOB stopped waiting on is neither applied nor skipped, and
    # the operator has to know before touching the machine again.
    if unknown_cmds:
        print()
        print(f"  {_c.yellow_bold}{t('fixes.unknown_items_title')}{_c.reset}")
        for cmd in unknown_cmds:
            print(f"  ⚠ {_output.command(cmd)}")

    # Auto-fix summary — list every command that was applied
    if config.yes and applied_cmds:
        print()
        print(f"{_c.blue_bold}  [{t('fixes.auto_summary_title')}]{_c.reset}")
        for cmd in applied_cmds:
            print(f"  ✔ {_output.command(cmd)}")

    # What BOB did not apply: diagnostics it can only show, and findings with
    # no command at all. Same block as the dry run, so the two cannot drift.
    _print_unapplied(diag_items, manual_items, t, _c)
