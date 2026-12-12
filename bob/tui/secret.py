"""v0.50.0 (B-047) — the secret notepad's screen: the first row of the
notepads list in ``--manage-team`` (decided with the user, 11 December 2026).

Its entries, each with whom it is encrypted for (read from the file's first
packets, nothing decrypted); Enter shows one, e edits it, n makes one, d
deletes one, c re-encrypts the store for the declared keys (a master), m
declares your own key. Every pass runs on the person's terminal, under their
account, BOB's screen paused — gpg asks the passphrase there, BOB reads none
and captures nothing; what was run is written to the team journal by root.
What pass and the editors do is in bob/secret.py, measured.

Like every module under bob/tui, this one never imports curses at top level.
"""

from __future__ import annotations

from bob.output import CLEAR_TERMINAL
from bob.tui import _keys

#: The entries. c (re-encrypt) is a master's, announced to a master only.
_KEYS = _keys.NAVIGATION + (_keys.labelled(_keys.SELECT, "entry"), _keys.labelled(_keys.NOTEPAD_EDIT, "entry"),
                            _keys.labelled(_keys.NEW, "entry"), _keys.labelled(_keys.DELETE, "entry"), _keys.MY_KEY,
                            _keys.HELP) + _keys.NESTED_EXIT
_MASTER_KEYS = _KEYS[:-2] + (_keys.REENCRYPT,) + _KEYS[-2:]
#: m — one of your secret keys, by its digit (nine at most, as every menu).
_MY_KEY_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.pick(9), _keys.HELP) + _keys.NESTED_EXIT

_TITLE = "  bob --manage-team    "
#: The keys that run pass.
_RUNS_PASS = (_keys.SELECT, _keys.NOTEPAD_EDIT, _keys.NEW, _keys.DELETE, _keys.REENCRYPT)


def refusal(t, decl, me: "str | None", st, tool: "str | None", euid: int, privileged: bool) -> str:
    """Why pass is not run from here; "" when it may be. pass runs as the
    person — their keys, their agent — never as root; and through sudo bob,
    so that root writes what was run to the team journal."""
    from bob import secret as S
    from bob.tui import _keys as K
    if euid == 0:
        return t("secret.not_as_root")
    if not privileged:
        return t("secret.needs_journal") + K.root_hint(t)
    if tool is None or me is None or me not in S.holders(decl) or me not in decl.keys or not st.readable:
        return t("secret.cannot_run")
    return ""


def _cmd(argv: "list[str]") -> str:
    import shlex
    return shlex.join(argv)


def info_lines(t, decl, me: "str | None", st, editor: "tuple[str, list[str] | None]", tool: "str | None",
               shm: bool, in_keyring: bool) -> "list[tuple[str, str]]":
    """What is true before any entry: the tool, the person's access and key,
    the recipients against the declaration, the editor, the limits."""
    from bob import secret as S
    from bob import team
    out: "list[tuple[str, str]]" = []
    if tool is None:
        # v0.50.0 (the user, 11 December 2026) — the tool in the tools' blue,
        # the command in the violet of what is typed as it is (bob/_names.py).
        from bob import _names
        from bob.checks._run import install_advice, install_command
        command = install_command("pass")
        how = _names.tone(command, "verbatim") if command else install_advice(t, "pass")
        out.append(("  " + t("secret.no_pass", tool=_names.tool("pass"), how=how), "warn"))
    if me is None or me not in S.holders(decl):
        out.append(("  " + t("secret.not_holder", account=me or "?"), "warn"))
    elif me not in decl.keys:
        out.append(("  " + t("secret.no_key"), "warn"))
    elif not in_keyring:
        out.append(("  " + t("secret.key_not_in_store", fingerprint=decl.keys[me]), "warn"))
    else:
        out.append(("  " + t("secret.your_key", fingerprint=decl.keys[me]), "info"))
    others = [a for a in S.without_key(decl) if a != me]
    if others:
        out.append(("  " + t("secret.others_without_key", accounts=", ".join(others)), "info"))
    if not st.exists:
        out.append(("  " + t("secret.no_store_master" if me in team.masters(decl) else "secret.no_store",
                             path=str(S.DIR)), "warn"))
    elif not st.readable:
        out.append(("  " + t("secret.store_closed", path=str(S.DIR)), "warn"))
    else:
        want = set(S.recipients(decl).values())
        if not st.gpg_id:
            out.append(("  " + t("secret.not_initialised"), "warn"))
        elif set(st.gpg_id) != want:
            out.append(("  " + t("secret.recipients_differ", have=len(set(st.gpg_id)), want=len(want)), "warn"))
        elif not st.signed:
            out.append(("  " + t("secret.not_signed"), "warn"))
        else:
            out.append(("  " + t("secret.recipients_ok", count=len(want),
                                 masters=", ".join(m for m in team.masters(decl) if m in decl.keys)), "info"))
    name, command = editor
    from bob import _names
    out.append(("  " + (t("secret.editor_ok", command=_names.tone(_cmd(command), "verbatim")) if command
                        else t("secret.editor_refused", editor=_names.tool(name))), "info" if command else "warn"))
    if not shm:
        out.append(("  " + t("secret.no_shm", path=str(S.SHM)), "warn"))
    out.append(("  " + t("secret.limits"), "info"))
    # v0.50.0 — this screen has a menu: its yellow lines mark their tools here
    # (the tools' blue goes with the yellow texts: bob/tui/fixlog.tools_in).
    return [(_names.tools_marked(text) if kind == "warn" else text, kind) for text, kind in out]


def entry_rows(t, decl, st, keys) -> "list[str]":
    """One line an entry: its number, its name, whom it is encrypted for."""
    from bob import _columns
    from bob import secret as S
    rows = []
    for n, entry in enumerate(st.entries, 1):
        owners, missing, foreign = S.for_whom(entry, decl, keys)
        if entry.keyids is None:
            said = t("secret.entry_unread")
        elif missing:
            said = "⚠ " + t("secret.entry_missing", accounts=", ".join(missing))
        else:
            said = t("secret.entry_team", count=len(owners))
        if foreign:
            said += " — ⚠ " + t("secret.entry_foreign")
        rows.append([f"{n:>2}", entry.name, said])
    return ["  " + line for line in _columns.table(rows)]


#: The terminal cleared, and its scrollback asked to be cleared (CSI 3J), once
#: an entry shown by pass was read (bob/output.py). Not measured: a terminal
#: that ignores CSI 3J, a multiplexer or a recorder keeps what pass printed.
CLEAR = CLEAR_TERMINAL


def _paused(stdscr, t, argv: "list[str]", extra_env: "dict[str, str]", runner=None, clear: bool = False,
            wait=None) -> int:
    """*argv* on the terminal through bob/tui/audit.py's handover, with the
    store's environment; its code. *clear*: the terminal wiped after Enter."""
    import os
    import subprocess
    import sys
    from bob.tui import audit

    def run(words, **kw):
        return (runner or subprocess.run)(words, env={**os.environ, **extra_env}, **kw)

    def then(text):
        try:
            (wait or audit._wait_enter)(text)
        finally:
            if clear:
                try:
                    sys.stdout.write(CLEAR)
                    sys.stdout.flush()
                except (OSError, ValueError):
                    pass
    return audit.handover(stdscr, argv, t, runner=run, wait=then)


def _record(t, action: str, entry: str, code: int, said: "list[str]") -> None:
    from bob import secret as S
    from bob import team_journal as TJ
    try:
        S.ran(action, entry, code, t=t, say=said.append)
    except Exception as exc:     # noqa: BLE001 — the journal is root's: a refusal is said, never raised
        said.append(t("team.not_recorded", path=str(TJ.path()), reason=str(exc) or type(exc).__name__))


def secret_keys(colons: str) -> "list[tuple[str, str]]":
    """(fingerprint, first user id) of each secret key ``gpg --with-colons
    --list-secret-keys`` printed: the primary key's fingerprint only."""
    out: "list[list[str]]" = []
    pending = False
    for line in colons.splitlines():
        f = line.split(":")
        if f[0] == "sec":
            pending = True
        elif f[0] == "ssb":
            pending = False
        elif f[0] == "fpr" and pending and len(f) > 9:
            out.append([f[9].upper(), ""])
            pending = False
        elif f[0] == "uid" and out and not out[-1][1] and len(f) > 9:
            out[-1][1] = f[9]
    return [(a, b) for a, b in out]


def _my_key(stdscr, curses, t, decl, me: str) -> str:
    """m — one of your secret keys, declared (``--team key``, root's) and
    added to the store's keyring (as you)."""
    import subprocess
    from bob import secret as S
    from bob.tui import _chrome
    from bob.tui.cron import _curses_choice_screen
    from bob.tui.team import _command
    try:
        done = subprocess.run(["gpg", "--batch", "--with-colons", "--list-secret-keys"], capture_output=True,
                              timeout=20, check=False)
        out = done.stdout.decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        out = ""
    keys = secret_keys(out)[:9]
    if not keys:
        return _chrome.refused(t("secret.no_secret_key"))
    picked = _curses_choice_screen(stdscr, t, _TITLE.lstrip() + t("secret.my_key_title"), t("secret.my_key_prompt"),
                                   [f"{fpr}  {name}" for fpr, name in keys], 0, topic="secret_my_key")
    if picked is None:
        return _chrome.info(t("team_wizard.cancelled"))
    fpr = keys[picked][0]
    said = []
    if decl.keys.get(me) != fpr:
        said.append(_command(stdscr, curses, t, ["key", fpr]))
    if S.DIR.is_dir():
        try:
            exported = subprocess.run(["gpg", "--batch", "--export", fpr], capture_output=True, timeout=20,
                                      check=False).stdout
            imported = subprocess.run(["gpg", "--batch", "--no-default-keyring", "--keyring", str(S.DIR / S.KEYRING),
                                       "--import"], input=exported, capture_output=True, timeout=20, check=False)
            code = imported.returncode if exported else 2
        except (OSError, subprocess.SubprocessError):
            code = 127
        said.append(_chrome.done(t("secret.key_added")) if code == 0 else _chrome.refused(t("secret.key_not_added",
                                                                                              code=code)))
        _record(t, "key", "", code, said)
    return " — ".join(s for s in said if s)


def run(stdscr, curses, t, has_color) -> str:
    """The secret notepad, until Esc; the status line it leaves."""
    import os
    import subprocess
    from bob import _collector
    from bob import manage_logs as ml
    from bob import secret as S
    from bob import team
    from bob.tui import _chrome
    from bob.tui import fixlog as _fl
    from bob.tui.team import _Context
    title = _TITLE + t("secret.title")
    status, cursor = "", 0
    while True:
        try:
            decl = team.load()
        except team.TeamError as exc:
            return _chrome.refused(t(f"team.err.{exc.key}", **exc.vars))
        if decl is None:
            return _chrome.refused(t("notepads.err.no_team"))
        me = team._actor()
        is_master = me in team.masters(decl)
        st = S.look()
        keys = S.key_ids() if st.readable else {}
        in_keyring = bool(me in decl.keys and decl.keys[me] in keys)
        editor, tool, shm = S.editor(), S.tool(), S.shm_ok()
        h, w = stdscr.getmaxyx()
        body = _fl._wrap(info_lines(t, decl, me, st, editor, tool, shm, in_keyring), w) + [("", "body")]
        targets: list = []
        if not st.exists and is_master:
            body.append(("  ➕ " + t("secret.create_row", path=str(S.DIR)), "ok"))
            targets.append(("create", len(body) - 1))
        first = len(body)
        body += [(line, "body") for line in entry_rows(t, decl, st, keys)]
        targets += [(e, first + i) for i, e in enumerate(st.entries)]
        if st.readable and not st.entries:
            body.append(("  " + t("secret.empty"), "body"))
        if st.more:
            body.append(("  " + t("secret.more", count=S.MAX_ENTRIES), "warn"))
        keys_shown = _MASTER_KEYS if is_master else _KEYS
        rows = [r for _t, r in targets]
        cursor = min(cursor, max(0, len(rows) - 1))
        body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, keys_shown, w))
        _fl._draw(stdscr, curses, t, title, body, keys_shown, has_color,
                  _fl._follow(rows[cursor], 0, body_h) if rows else 0, rows[cursor] if rows else None, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, keys_shown)
        from bob.tui import _help
        if _help.handled(act, stdscr, curses, t, has_color, "secret"):
            continue
        if act == _keys.BACK:
            return ""
        if act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            if rows:
                cursor = rows.index(_fl._move(curses, act, ch, rows[cursor], rows, body_h))
            continue
        target = targets[cursor][0] if targets else None
        said: "list[str]" = []
        if act == _keys.SELECT and target == "create":
            if not _collector.privileged():
                status = _chrome.refused(t("notepads.err.needs_root") + _keys.root_hint(t))
            elif _chrome.ask_confirm(stdscr, curses, t, t("secret.create_confirm", path=str(S.DIR),
                                                           accounts=", ".join(S.holders(decl)))):
                ctx = _Context(stdscr, curses, t)
                try:
                    status = _chrome.done(S.sync_served(t=t, say=ctx.say))
                except (S.SecretError, team.TeamError, OSError) as exc:
                    status = _chrome.refused(getattr(exc, "key", "") and t(f"secret.err.{exc.key}", **exc.vars)
                                             or str(exc))
            continue
        if act == _keys.MY_KEY:
            status = _my_key(stdscr, curses, t, decl, me) if me else _chrome.refused(t("team.err.no_login"))
            continue
        if act not in _RUNS_PASS:
            continue
        # Everything below runs pass: refused, the reason said, where it cannot.
        why = refusal(t, decl, me, st, tool, os.geteuid(), _collector.privileged())
        if why:
            status = _chrome.refused(why)
            continue
        if isinstance(target, S.Entry) and not S.valid_entry(target.name):
            # A file named so that pass or a shell could read it otherwise: left.
            status = _chrome.refused(t("secret.err.bad_entry", entry=target.name))
            continue
        environ = S.env(decl, editor[1], _tty())
        if act in (_keys.NOTEPAD_EDIT, _keys.NEW) and (editor[1] is None or not shm):
            status = _chrome.refused(t("secret.editor_refused", editor=editor[0]) if editor[1] is None
                                     else t("secret.no_shm", path=str(S.SHM)))
            continue
        if act == _keys.SELECT and isinstance(target, S.Entry):
            code = _paused(stdscr, t, S.argv("show", decl, target.name), environ, clear=True)
            _record(t, "show", target.name, code, said)
        elif act == _keys.NOTEPAD_EDIT and isinstance(target, S.Entry):
            code = _paused(stdscr, t, S.argv("edit", decl, target.name), environ)
            _record(t, "edit", target.name, code, said)
        elif act == _keys.NEW:
            typed = ml._context_input(stdscr, t, None, t("secret.new_prompt"))
            name = (typed or "").strip()
            if not name:
                continue
            if not S.valid_entry(name) or any(e.name == name for e in st.entries):
                status = _chrome.refused(t("secret.bad_new", entry=name))
                continue
            code = _paused(stdscr, t, S.argv("new", decl, name), environ)
            _record(t, "new", name, code, said)
        elif act == _keys.DELETE and isinstance(target, S.Entry):
            if not _chrome.ask_confirm(stdscr, curses, t, t("secret.delete_confirm", entry=target.name)):
                status = _chrome.info(t("team_wizard.cancelled"))
                continue
            try:
                code = subprocess.run(S.argv("delete", decl, target.name), env={**os.environ, **environ},
                                      capture_output=True, timeout=30, check=False).returncode
            except (OSError, subprocess.SubprocessError):
                code = 127
            _record(t, "delete", target.name, code, said)
        elif act == _keys.REENCRYPT and is_master:
            fprs = S.recipients(decl)
            if not fprs:
                status = _chrome.refused(t("secret.err.no_recipient"))
                continue
            if not _chrome.ask_confirm(stdscr, curses, t, t("secret.reencrypt_confirm", count=len(fprs),
                                                           accounts=", ".join(fprs))):
                status = _chrome.info(t("team_wizard.cancelled"))
                continue
            code = _paused(stdscr, t, S.argv("reencrypt", decl), environ)
            _record(t, "reencrypt", "", code, said)
        else:
            continue
        status = (_chrome.done if code == 0 else _chrome.refused)(
            " — ".join([t("secret.ran", code=code)] + [s.strip() for s in said if s.strip()]))


def _tty() -> "str | None":
    import os
    try:
        return os.ttyname(0)
    except OSError:
        return None
