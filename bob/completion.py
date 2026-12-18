"""Bash completion install helper.

v0.17.1: this module printed nine messages and translated none of them. A
French operator ran ``--install-completion`` and got English, including the one
line that says the completion is not active until a new shell — which is why an
option that *was* in the installed file looked missing.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

from bob import i18n

# The marker the install writes; its presence is how BOB knows completion is set
# up (and when to stop nagging about it on each run).
_COMPLETION_MARKER = Path("/etc/bash_completion.d/bob")


def completion_installed() -> bool:
    """True if the bash-completion script is installed system-wide.

    Used to decide whether to print the one-line "run --install-completion" hint
    on each audit: pip/pipx cannot print a post-install message, so BOB surfaces
    it itself on every run until the marker exists, then goes quiet.
    """
    try:
        return _COMPLETION_MARKER.exists()
    except OSError:
        return False


def should_show_completion_hint(*, is_tty: bool, quiet: bool) -> bool:
    """Whether to print the 'run --install-completion' hint on this run.

    Shown on an interactive run (TTY, not --quiet) until completion is installed,
    so it never pollutes piped/quiet output and stops nagging once set up.
    """
    return is_tty and not quiet and not completion_installed()


#: Where the completion script and the sudo-PATH symlink go. Module constants
#: so the install logic can be exercised against a temporary tree.
_DST_COMP = Path("/etc/bash_completion.d/bob")
_DST_BIN = Path("/usr/local/bin/bob")


def install_completion(*, _split=None, ask=None, runner=None) -> int:
    """Install the bash completion script (root), then offer the sudo PATH
    link. Returns an exit code.

    v0.54.0 (B-103) — the link is no longer made by root. Measured on a real
    Linux Mint 22.3 (18 December 2026): root replaced /usr/local/bin/bob with a
    link to the calling account's ~/.local/bin/bob, a file that account
    writes; an account allowed only ``sudo /usr/local/bin/bob`` put its own
    script there, and the next ``sudo bob`` ran it as root (uid 0). The
    completion file is BOB's own and stays root's work; the link is made by
    the account itself, through its own sudo or doas, the command shown and
    confirmed first — its rules decide, as for ``--fix --apply``. A
    /usr/local/bin/bob that is not a link is never replaced."""
    ok = True

    src      = Path(__file__).parent / "data" / "bob.bash-completion"
    dst_comp = _DST_COMP
    if not src.exists():
        print("✖ " + i18n.t("completion.data_missing", path=str(src)), file=sys.stderr)
        ok = False
    elif not dst_comp.parent.exists():
        print("✖ " + i18n.t("completion.dir_missing"), file=sys.stderr)
        ok = False
    else:
        try:
            shutil.copy2(src, dst_comp)
            print("✔ " + i18n.t("completion.installed", path=str(dst_comp)))
        except OSError as exc:
            print("✖ " + i18n.t("completion.install_failed", error=str(exc)), file=sys.stderr)
            ok = False

    from bob._sandbox import _invoker_identity
    if _invoker_identity() is None:
        # A root login, or an account BOB cannot find: no account's bob to link.
        print("ℹ  " + i18n.t("completion.symlink_skipped_no_sudo"))
    else:
        # The parent (root) returns the child's code; the child, the account
        # behind sudo or doas, goes on below — no operation served to it.
        code = (_split or _split_to_the_account)()
        if code is not None:
            return code
        ok = _link_as_the_account(ask, runner) and ok

    if ok:
        # The line that matters. It used to be an unmarked, untranslated
        # trailer under two ✔ lines, and it is the only thing standing between
        # a correct install and an operator concluding an option is missing.
        print()
        print("⚠  " + i18n.t("completion.reload_title"))
        print("   " + i18n.t("completion.reload_how"))
    return 0 if ok else 3


def _split_to_the_account() -> "int | None":
    """Root: the child, as the account behind sudo or doas, served nothing."""
    from bob import _collector
    from bob._sandbox import _invoker_identity
    return _collector.split(_invoker_identity(), frozenset())


def _link_as_the_account(ask=None, runner=None) -> bool:
    """As the account (never root): /usr/local/bin/bob → its ~/.local/bin/bob,
    through its own sudo or doas once confirmed, then read again — a code 0
    proves nothing. False only when a command ran and the link is not there."""
    import os
    import pwd
    import shlex
    import subprocess
    from bob import team
    if os.geteuid() == 0:
        raise PermissionError("the link is made by the account, never by root")
    dst_bin = _DST_BIN
    try:
        candidate = Path(pwd.getpwuid(os.getuid()).pw_dir) / ".local" / "bin" / "bob"
    except KeyError:
        candidate = None
    # exists() returns False for broken/circular symlinks, so this also
    # guards against those cases.
    if candidate is None or not candidate.exists():
        print("ℹ  " + i18n.t("completion.symlink_skipped_missing"))
        return True
    if dst_bin.exists() and candidate.resolve() == dst_bin.resolve():
        # v0.24.0: the symlink is already there and correct. This case used to
        # fall through to "bob not found in ~/.local/bin" — on every second run
        # of --install-completion, the binary had been found and was exactly
        # where the message said it was not.
        print("✔ " + i18n.t("completion.symlink_up_to_date", dst=str(dst_bin), src=str(candidate)))
        return True
    if os.path.lexists(dst_bin) and not dst_bin.is_symlink():
        print("ℹ  " + i18n.t("completion.link_occupied", dst=str(dst_bin)))
        return True
    words = ["ln", "-sfn", "--", str(candidate), str(dst_bin)]
    prefix = team.run_prefix()
    if prefix is None:
        print("ℹ  " + i18n.t("completion.link_no_tool", cmd=shlex.join(words)))
        return True
    argv = prefix + words
    print("ℹ  " + i18n.t("completion.link_offer", cmd=shlex.join(argv)))
    if ask is None:
        from bob._tty import safe_input as ask
    if ask("   " + i18n.t("completion.link_ask") + " ").strip().lower() != "y":
        print("ℹ  " + i18n.t("completion.link_declined", cmd=shlex.join(argv)))
        return True
    run = runner or (lambda a: subprocess.run(a).returncode)
    try:
        code = run(argv)
    except OSError:
        code = 127
    try:
        linked = dst_bin.is_symlink() and os.readlink(dst_bin) == str(candidate)
    except OSError:
        linked = False
    if linked:
        print("✔ " + i18n.t("completion.symlink_created", dst=str(dst_bin), src=str(candidate)))
        return True
    print("✖ " + i18n.t("completion.link_not_made", dst=str(dst_bin), src=str(candidate), code=code),
          file=sys.stderr)
    return False
