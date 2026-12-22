"""v0.47.0 (B-069) — the ssh entry of ``bob --manage-config``: its menu, the
account's keys, a key's sheet.

Asked by the user (4 December 2026): keys shown with enough said to remember
what each is for, when it was made and by whom. What each line rests on is in
bob/ssh_keys.py; what is not measured is said.

Like every module under bob/tui, this one never imports curses at top level.
"""

from __future__ import annotations

import base64
import os
from datetime import datetime

from bob.tui import _keys

#: v0.48.0 (B-070) — 5, the knowledge base of the directives.
_MENU_ITEMS = ("files", "keys", "allowed", "host", "knowledge")
_MENU_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.pick(len(_MENU_ITEMS)), _keys.HELP) + _keys.NESTED_EXIT
_LIST_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.labelled(_keys.NEW, "key"),
                                 _keys.labelled(_keys.DELETE, "key"), _keys.HELP) + _keys.NESTED_EXIT
_HOST_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.labelled(_keys.DELETE, "key"),
                                 _keys.HELP) + _keys.NESTED_EXIT
_HOST_SHEET_KEYS = _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT
_ALLOWED_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.labelled(_keys.NEW, "allowed"), _keys.labelled(_keys.DELETE, "allowed"),
                                    _keys.HELP) + _keys.NESTED_EXIT
_ALLOWED_SHEET_KEYS = _keys.NAVIGATION + (_keys.labelled(_keys.DELETE, "allowed"), _keys.HELP) + _keys.NESTED_EXIT
_SHEET_KEYS = _keys.NAVIGATION + (_keys.KEY_COMMENT, _keys.PASSPHRASE, _keys.AGENT, _keys.RETIRE, _keys.HELP) \
    + _keys.NESTED_EXIT
_KIND_NAME = {"ed25519": "Ed25519", "ed25519-sk": "Ed25519-SK", "ecdsa": "ECDSA", "ecdsa-sk": "ECDSA-SK",
              "rsa": "RSA", "dsa": "DSA"}


def _title(t, *parts: str) -> str:
    from bob.tui.config import _title as config_title
    return config_title(t, t("config_files.tool.ssh"), *parts)


def _when(t, stamp: "float | None") -> str:
    """A file's creation date, said as the file's; or that it is not known."""
    if stamp is None:
        return t("ssh_keys_ui.born_unknown")
    from bob import i18n
    from bob._python_support import display_date
    at = datetime.fromtimestamp(stamp)
    return t("ssh_keys_ui.born", date=display_date(at.strftime("%Y-%m-%d"), i18n.current_lang()),
             time=at.strftime("%H:%M"))


def _record_date(t, stamp: str) -> str:
    """The register's ISO date, said like a file's; the raw text if it is not one."""
    try:
        at = datetime.fromisoformat(stamp)
    except ValueError:
        return stamp
    from bob import i18n
    from bob._python_support import display_date
    return t("ssh_keys_ui.at", date=display_date(at.strftime("%Y-%m-%d"), i18n.current_lang()),
             time=at.strftime("%H:%M"))


def _short(path, home) -> str:
    text = str(path)
    return "~" + text[len(str(home)):] if home and text.startswith(str(home) + "/") else text


def type_text(t, key) -> str:
    name = _KIND_NAME.get(key.kind)
    if not name:
        return t("ssh_keys_ui.type_unread")
    return t("ssh_keys_ui.type_bits", kind=name, bits=key.bits) if key.bits else name


def _passphrase(t, key) -> "tuple[str, str]":
    if key.private is None:
        return t("ssh_keys_ui.pass_no_private"), "info"
    if key.passphrase is None:
        return t("ssh_keys_ui.pass_unread"), "warn"
    return (t("ssh_keys_ui.pass_yes"), "body") if key.passphrase else (t("ssh_keys_ui.pass_no"), "warn")


_LABELS = ("type", "fingerprint", "comment", "passphrase")


def _files_laid(t, files, home) -> "list[str]":
    """A key's files, one line each, in columns (bob/_columns.py); *home*
    shortens the account's own paths."""
    from bob import _columns
    rows = []
    for facts in files:
        path = _short(facts.path, home) if home is not None else str(facts.path)
        if not facts.readable:
            rows.append([path, t("ssh_keys_ui.file_unreadable")])
            continue
        rows.append([path, f"{facts.owner} {facts.mode:o}", _when(t, facts.born),
                     t("ssh_keys_ui.link", target=facts.link) if facts.link else ""])
    return ["  " + line for line in _columns.table(rows)]


def _label(t, label: str) -> str:
    """*label* padded to the longest label of the sheets in the language
    shown (v0.50.0: a fixed 14 columns, which the French "Phrase de passe :"
    overran)."""
    width = max(len(t("ssh_keys_ui.label." + x)) for x in _LABELS)
    return t("ssh_keys_ui.label." + label).ljust(width)


def list_rows(t, panel, home=None) -> "list[tuple[str, str]]":
    """One row per key: name, type, passphrase, comment."""
    from bob import _names
    from bob import _columns
    # v0.50.0 — in columns: the type was padded to a fixed 16.
    laid = _columns.table([[_names.mark(k.name), type_text(t, k), k.comment or t("ssh_keys_ui.no_comment")]
                           for k in panel.keys])
    rows = []
    for key, line in zip(panel.keys, laid, strict=True):
        mark = "🔒" if key.passphrase else ("⚠" if key.private and key.passphrase is False else " ")
        kind = "warn" if (key.mismatch or (key.private and key.passphrase is False)) else "body"
        rows.append((f"  {mark} {line}", kind))
    return rows


def sheet_lines(t, key, agent_state: str, registry_state: str, home=None) -> "list[tuple[str, str]]":
    """A key's sheet: what is measured, where it serves, what is not measured."""
    lines: "list[tuple[str, str]]" = []

    def row(label: str, text: str, kind: str = "body") -> None:
        lines.append((f"  {_label(t, label)} {text}", kind))

    row("type", type_text(t, key))
    row("fingerprint", key.fingerprint or t("ssh_keys_ui.fingerprint_unread"),
        "body" if key.fingerprint else "warn")
    if key.public is None:
        row("comment", t("ssh_keys_ui.comment_no_pub"), "info")
    else:
        row("comment", key.comment or t("ssh_keys_ui.no_comment"))
        lines.append(("  " + " " * (len(_label(t, "comment")) + 1) + t("ssh_keys_ui.comment_public"), "info"))
    row("passphrase", *_passphrase(t, key))
    if key.mismatch:
        lines.append(("  " + t("ssh_keys_ui.mismatch", name=key.name), "warn"))
    if key.pem and not key.blob:
        lines.append(("  " + t("ssh_keys_ui.pem_no_pub"), "info"))
    if key.private is None:
        lines.append(("  " + t("ssh_keys_ui.public_only"), "info"))
    lines.append(("", "body"))
    lines.append(("  " + t("ssh_keys_ui.head_files"), "title"))
    # v0.50.0 — in columns: the file, its owner and mode, its date, its link.
    files = [(facts, private) for facts, private in ((key.private, True), (key.public, False),
                                                    (key.certificate, False)) if facts is not None]
    laid = iter(_files_laid(t, [facts for facts, _p in files], home))
    for facts, private in files:
        lines.append((next(laid), "body" if facts.readable else "warn"))
        if facts.readable and private and facts.mode & 0o077:
            lines.append(("    " + t("ssh_keys_ui.private_open", mode=f"{facts.mode:o}"), "warn"))
    lines.append(("  " + t("ssh_keys_ui.born_is_file"), "info"))
    lines.append(("", "body"))
    lines.append(("  " + t("ssh_keys_ui.head_origin"), "title"))
    record = key.record
    if record:
        lines.append(("  " + t("ssh_keys_ui.made_by_bob", date=_record_date(t, record["created"]),
                                account=record["account"], host=record["host"]), "body"))
        lines.append(("  " + t("ssh_keys_ui.usage", usage=record["usage"] or t("ssh_keys_ui.usage_none")), "body"))
    elif registry_state in ("unreadable", "malformed"):
        lines.append(("  " + t(f"ssh_keys_ui.registry_{registry_state}"), "warn"))
    else:
        lines.append(("  " + t("ssh_keys_ui.made_elsewhere"), "info"))
    lines.append(("", "body"))
    lines.append(("  " + t("ssh_keys_ui.head_uses"), "title"))
    for path, n, block in key.config:
        lines.append(("  " + t("ssh_keys_ui.use_config", path=_short(path, home), line=n, block=block), "body"))
    if key.config_unread:     # never "named by none" on lines BOB did not compare
        where = ", ".join(t("ssh_keys_ui.unread_line", path=_short(path, home), line=n) if n
                          else t("ssh_keys_ui.unread_file", path=_short(path, home))
                          for path, n in key.config_unread)
        lines.append(("  " + t("ssh_keys_ui.use_config_unread", where=where), "warn"))
    elif not key.config:
        lines.append(("  " + t("ssh_keys_ui.use_no_config"), "info"))
    if key.default_name:
        lines.append(("  " + t("ssh_keys_ui.use_default"), "body"))
    if key.agent is True:
        lines.append(("  " + t("ssh_keys_ui.agent_loaded"), "body"))
    elif key.agent is False:
        lines.append(("  " + t("ssh_keys_ui.agent_not_loaded"), "info"))
    else:
        lines.append(("  " + t(f"ssh_keys_ui.agent_{agent_state}"), "info"))
    if key.authorized:
        lines.append(("  " + t("ssh_keys_ui.use_authorized"), "warn"))
    if key.public is not None and key.blob and not key.mismatch:
        lines.append(("", "body"))
        lines.append(("  " + t("ssh_keys_ui.head_public"), "title"))
        text = f"{key.algo} {base64.b64encode(key.blob).decode()} {key.comment}".rstrip()
        lines += [("  " + text[i:i + 72], "verbatim") for i in range(0, len(text), 72)]
        lines.append(("  " + t("ssh_keys_ui.copy_whole", path=_short(key.public.path, home)), "info"))
    lines.append(("", "body"))
    lines.append(("  " + t("ssh_keys_ui.not_measured"), "info"))
    return lines


def menu_rows(t, panel_count: "int | None", files_summary: str,
              allowed: "tuple[int, str]" = (0, "absent"),
              host: "tuple[int, str]" = (0, "absent")) -> "list[tuple[str, str]]":
    keys = (t("ssh_keys_ui.menu_keys_unread") if panel_count is None
            else t("ssh_keys_ui.menu_keys_count", count=panel_count))
    count, state = allowed
    lines = (t("ssh_keys_ui.menu_allowed_count", count=count) if state == "read"
             else t("ssh_keys_ui.allowed_" + state))
    return [(f"  1  📄 {t('ssh_keys_ui.menu.files')} — {files_summary}", "body"),
            (f"  2  🔑 {t('ssh_keys_ui.menu.keys')} — {keys}", "body"),
            (f"  3  🚪 {t('ssh_keys_ui.menu.allowed')} — {lines}", "warn" if state == "unreadable" else "body"),
            (f"  4  🖥 {t('ssh_keys_ui.menu.host')} — "
             + (t("ssh_keys_ui.menu_keys_count", count=host[0]) if host[1] == "read"
                else t("ssh_keys_ui.host_" + host[1])), "warn" if host[1] == "unreadable" else "body"),
            (f"  5  📖 {t('ssh_keys_ui.menu.knowledge')} — {_knowledge_count(t)}", "body")]


def _knowledge_count(t) -> str:
    from bob import ssh_knowledge as K
    return t("ssh_keys_ui.menu_knowledge_count", server=len(K.directives("sshd")), client=len(K.directives("ssh")))


def menu(stdscr, curses, t, has_color, files_screen) -> str:
    """The ssh entry: 1 its files (the screen of every tool), 2 your keys,
    3 the keys allowed into this account, 4 this host's keys, 5 the knowledge
    base of the directives."""
    from bob import config_files as C
    from bob import ssh_keys as K
    from bob.tui import _help
    from bob.tui import fixlog as _fl
    cursor, status = 0, ""
    while True:
        found = C.files("ssh")
        readable = t("config_ui.home_files", count=sum(1 for f in found if f.state == "readable"))
        panel = K.keys(agent=False)
        count = None if panel.folder == "unreadable" else len(panel.keys)
        entries, state = K.allowed()
        hosts, host_state = K.host_keys()
        _fl._draw(stdscr, curses, t, _title(t), menu_rows(t, count, readable, (sum(1 for e in entries if e.blob), state),
                                                          (len(hosts), host_state)), _MENU_KEYS,
                  has_color, 0, cursor, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _MENU_KEYS)
        if _help.handled(act, stdscr, curses, t, has_color, "ssh_menu"):
            continue
        if act == _keys.BACK:
            return ""
        if act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor = _fl._move(curses, act, ch, cursor, list(range(len(_MENU_ITEMS))), len(_MENU_ITEMS))
        elif act == _keys.SELECT or (act and act.startswith("pick:")):
            cursor = cursor if act == _keys.SELECT else ch - ord("1")
            if _MENU_ITEMS[cursor] == "files":
                status = files_screen()
            elif _MENU_ITEMS[cursor] == "keys":
                status = key_list(stdscr, curses, t, has_color)
            elif _MENU_ITEMS[cursor] == "host":
                status = host_list(stdscr, curses, t, has_color)
            elif _MENU_ITEMS[cursor] == "knowledge":
                from bob.tui import ssh_knowledge as SK
                status = SK.index(stdscr, curses, t, has_color)
            else:
                status = allowed_list(stdscr, curses, t, has_color)


def key_list(stdscr, curses, t, has_color) -> str:
    """The account's keys; Enter opens one."""
    from bob import ssh_keys as K
    from bob.tui import _chrome, _help
    from bob.tui import fixlog as _fl
    home = K._home()
    cursor, status = 0, ""
    panel = K.keys(home)
    while True:
        rows = list_rows(t, panel, home)
        body = [("  " + t("ssh_keys_ui.list_head", path=_short(home / ".ssh", home)), "info"), ("", "body")]
        first = len(body)
        if panel.folder != "read":
            body.append(("  " + t(f"ssh_keys_ui.folder_{panel.folder}"), "warn" if panel.folder == "unreadable"
                         else "info"))
        elif not rows:
            body.append(("  " + t("ssh_keys_ui.no_keys"), "info"))
        body += rows
        h, w = stdscr.getmaxyx()
        tail = [("", "body"), ("  " + t("ssh_keys_ui.list_legend"), "info")]
        if panel.registry in ("unreadable", "malformed"):
            tail.append(("  " + t(f"ssh_keys_ui.registry_{panel.registry}"), "warn"))
        cursor = min(cursor, max(0, len(rows) - 1))
        at = first + cursor if rows else None
        _fl._draw(stdscr, curses, t, _title(t, t("ssh_keys_ui.menu.keys")), body + _fl._wrap(tail, w),
                  _LIST_KEYS, has_color, 0, at, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _LIST_KEYS)
        if _help.handled(act, stdscr, curses, t, has_color, "ssh_keys"):
            continue
        if act == _keys.BACK:
            return ""
        if act in (_keys.MOVE, _keys.PAGE, _keys.EDGE) and rows:
            body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, _LIST_KEYS, w))
            idx = list(range(first, first + len(rows)))
            cursor = idx.index(_fl._move(curses, act, ch, first + cursor, idx, body_h))
        elif act == _keys.SELECT and rows:
            status = _sheet(stdscr, curses, t, has_color, panel, panel.keys[cursor], home)
            panel = K.keys(home)
        elif act == _keys.NEW:
            status, made = new_key(stdscr, curses, t, home)
            panel = K.keys(home)
            key = next((k for k in panel.keys if k.name == made), None)
            if key:
                cursor = panel.keys.index(key)
                status = _sheet(stdscr, curses, t, has_color, panel, key, home, status)
                panel = K.keys(home)            # the sheet may have changed or retired it
        elif act == _keys.DELETE and rows:
            # v0.58.0 (user, 21 December 2026) — delete keys from ~/.ssh, chosen
            # in the list; a restorable copy of each kept first (Retire stays).
            status = _delete_keys(stdscr, curses, t, has_color, panel, home)
            panel = K.keys(home)


def _delete_keys(stdscr, curses, t, has_color, panel, home) -> str:
    """d: delete keys from ~/.ssh, chosen in the list (pick, many); a
    restorable copy of each kept first in ~/.ssh/retired/<day>/. What still
    uses a marked key is named in the confirmation. v0.58.0 (user, 21 December
    2026)."""
    from bob import _names
    from bob import ssh_keys as K
    from bob.tui import _chrome, pick
    targets = list(panel.keys)
    if not targets:
        return _chrome.info(t("ssh_keys_ui.no_key_to_delete"))
    items = [_names.mark(k.name) for k in targets]
    chosen = pick.choose(stdscr, curses, t, has_color, _title(t, t("ssh_keys_ui.menu.keys")),
                         t("ssh_keys_ui.delete_keys_head"), items, many=True, topic="delete_keys")
    if not chosen:
        return ""
    picked = [targets[i] for i in chosen]
    serving = [k.name for k in picked if k.config or k.agent or k.authorized or k.default_name]
    question = t("ssh_keys_ui.delete_keys_confirm", count=len(picked))
    if serving:
        question = t("ssh_keys_ui.delete_keys_serving", names=", ".join(serving)) + " " + question
    if not _chrome.ask_confirm(stdscr, curses, t, question):
        return ""
    done: "list[str]" = []
    failed: "list[str]" = []
    for k in picked:
        try:
            K.delete(home, k)
            done.append(k.name)
        except K.SshKeyError as exc:
            failed.append(t("ssh_keys_ui.err." + exc.key, **exc.vars))
    parts: "list[str]" = []
    if done:
        parts.append(t("ssh_keys_ui.deleted", count=len(done)))
    parts += failed
    text = " ".join(p for p in parts if p)
    if done:
        return _chrome.done(text)
    return _chrome.refused(text) if text else ""


def _sheet(stdscr, curses, t, has_color, panel, key, home, status: str = "") -> str:
    """A key's sheet; c, p, a, d act on it, the key read again after each.
    Returns the status to show on the list (a key retired)."""
    from bob import ssh_keys as K
    from bob.tui import fixlog as _fl
    while True:
        body = sheet_lines(t, key, panel.agent, panel.registry, home)
        # Wrapped, never cut (found on the real Alpine, 4 December 2026).
        act = _fl._read(stdscr, curses, t, _title(t, t("ssh_keys_ui.menu.keys"), key.name),
                        _fl._wrap(body, stdscr.getmaxyx()[1]),
                        _SHEET_KEYS, has_color, status, topic="ssh_key")
        status = ""
        if act == _keys.BACK:
            return ""
        try:
            if act == _keys.KEY_COMMENT:
                status = _comment(stdscr, curses, t, key, home)
            elif act == _keys.PASSPHRASE:
                status = _passphrase_change(stdscr, curses, t, key, home)
            elif act == _keys.AGENT:
                status = _agent(stdscr, curses, t, key, panel.agent, home)
            elif act == _keys.RETIRE:
                status = _retire(stdscr, curses, t, key, home)
                if status.startswith("✔"):
                    return status
        except K.SshKeyError as exc:
            from bob.tui import _chrome
            status = _chrome.refused(t("ssh_keys_ui.err." + exc.key, **exc.vars))
        panel = K.keys(home)
        key = next((k for k in panel.keys if k.name == key.name), key)


def _run_on_terminal(stdscr, curses, t, argv, home, paused_key: str, before=None) -> "tuple[bool, str]":
    """*argv* confirmed (its words in full), then run on the terminal with
    BOB's pause line. (ran, status): ran False when not confirmed, or when
    *before* (run once confirmed) returns a status."""
    from bob.tui import _chrome
    from bob.tui import switch as _switch
    if not _chrome.ask_confirm(stdscr, curses, t, t("ssh_keys_ui.confirm_run", command=_shown(argv, home))):
        return False, _chrome.info(t("ssh_keys_ui.nothing_run"))
    if before is not None:
        stopped = before()
        if stopped:
            return False, stopped
    code, err = _switch._as_root(stdscr, argv, paused=t("ssh_keys_ui." + paused_key, command=_shown(argv, home)))
    if code != 0:
        return True, _chrome.refused(t("ssh_keys_ui.run_failed", tool=argv[0].rsplit("/", 1)[-1], code=code,
                                       error=err or "—"))
    return True, ""


def _reread(home, key):
    from bob import ssh_keys as K
    return next((k for k in K.keys(home).keys if k.name == key.name), None)


def _rewriting(stdscr, curses, t, key, home, argv, paused_key: str, op: str):
    """ssh-keygen -c and -p rewrite the private key and its .pub in place
    (O_TRUNC, no temporary file — measured 4 December 2026, OpenSSH 9.6): an
    interruption loses the key. Its files are copied first; the copy goes
    once the key reads back whole, and is said otherwise.
    Returns (status, the key read again or None)."""
    from bob import ssh_keys as K
    from bob.tui import _chrome
    copies: list = []

    def keep():
        try:
            copies.extend(K.safety_copy(home, key, op))
        except K.SshKeyError as exc:
            return _chrome.refused(t("ssh_keys_ui.err." + exc.key, **exc.vars) + " "
                                   + t("ssh_keys_ui.nothing_run"))
        return ""
    ran, status = _run_on_terminal(stdscr, curses, t, argv, home, paused_key, before=keep)
    after = _reread(home, key) if ran else None
    if copies and K.drop_copies(key, after, copies):
        copies = []
    if copies:
        kept = t("ssh_keys_ui.copy_before_kept", path=_short(copies[0].parent, home))
        status = (status + " " + kept) if status else _chrome.refused(kept)
    return status, after


def _comment(stdscr, curses, t, key, home) -> str:
    from bob import manage_logs as ml
    from bob import ssh_keys as K
    from bob.tui import _chrome
    typed = ml._context_input(stdscr, t, None, t("ssh_keys_ui.comment_prompt"), default=key.comment)
    if typed is None or typed == key.comment:
        return ""
    argv = K.comment_command(key, typed)
    if key.pem and not _chrome.ask_confirm(stdscr, curses, t, t("ssh_keys_ui.pem_rewritten")):
        return _chrome.info(t("ssh_keys_ui.nothing_run"))
    status, after = _rewriting(stdscr, curses, t, key, home, argv, "paused_existing", "comment")
    if status:
        return status
    if after and after.comment == typed:
        return _chrome.done(t("ssh_keys_ui.comment_done", comment=typed))
    return _chrome.refused(t("ssh_keys_ui.comment_not_read", comment=(after.comment if after else "") or "—"))


def _passphrase_change(stdscr, curses, t, key, home) -> str:
    from bob import ssh_keys as K
    from bob.tui import _chrome
    argv = K.passphrase_command(key)
    if key.pem and not _chrome.ask_confirm(stdscr, curses, t, t("ssh_keys_ui.pem_rewritten")):
        return _chrome.info(t("ssh_keys_ui.nothing_run"))
    status, after = _rewriting(stdscr, curses, t, key, home, argv, "paused_passphrase", "passphrase")
    if status:
        return status
    if after is None or after.passphrase is None:
        return _chrome.refused(t("ssh_keys_ui.passphrase_not_read"))
    return _chrome.done(t("ssh_keys_ui.passphrase_now_yes" if after.passphrase else "ssh_keys_ui.passphrase_now_none"))


def _agent(stdscr, curses, t, key, agent_state: str, home) -> str:
    from bob import ssh_keys as K
    from bob.tui import _chrome
    from bob.tui.cron import _curses_choice_screen
    if agent_state not in ("listed", "empty"):
        return _chrome.refused(t(f"ssh_keys_ui.agent_{agent_state}"))
    if key.agent:
        argv = K.agent_command(key, None)
        paused = "paused_agent_out"
    else:
        labels = [t("ssh_keys_ui.lifetime." + str(s)) for s in K.LIFETIMES]
        choice = _curses_choice_screen(stdscr, t, _title(t, t("ssh_keys_ui.menu.keys"), key.name),
                                       t("ssh_keys_ui.lifetime_prompt"), labels, 0)
        if choice is None:
            return ""
        argv = K.agent_command(key, K.LIFETIMES[choice])
        paused = "paused_existing"
    ran, status = _run_on_terminal(stdscr, curses, t, argv, home, paused)
    if status:
        return status
    after = _reread(home, key)
    if after is None or after.agent is None:
        return _chrome.refused(t("ssh_keys_ui.agent_not_reread"))
    return _chrome.done(t("ssh_keys_ui.agent_now_in" if after.agent else "ssh_keys_ui.agent_now_out"))


def _retire(stdscr, curses, t, key, home) -> str:
    """d: the key's files moved into ~/.ssh/retired/<day>/ — what still names
    it said first, then a confirmation of its own."""
    from datetime import date

    from bob import ssh_keys as K
    from bob.tui import _chrome
    day = date.today().isoformat()
    # The confirmation is one line: what still uses the key is on the sheet,
    # above it ("Where it serves"); the question points there.
    question = t("ssh_keys_ui.retire_confirm", name=key.name, path=f"~/.ssh/{K.RETIRED}/{day}/")
    if key.agent:           # moving its files leaves it usable in the agent
        question = t("ssh_keys_ui.retire_in_agent") + " " + question
    if key.config or key.agent or key.authorized or key.default_name:
        question = t("ssh_keys_ui.retire_still") + " " + question
    elif key.config_unread or key.agent is None:     # not compared is never "unused"
        question = t("ssh_keys_ui.retire_unsure") + " " + question
    if not _chrome.ask_confirm(stdscr, curses, t, question):
        return _chrome.info(t("ssh_keys_ui.nothing_moved"))
    target = K.retire(home, key, day)
    return _chrome.done(t("ssh_keys_ui.retired", name=key.name, path=_short(target, home)))


def new_key(stdscr, curses, t, home) -> "tuple[str, str]":
    """n: a new key — its type, purpose, name and comment asked, the command
    shown in full and confirmed, then ssh-keygen run on the terminal, where it
    asks for the passphrase itself. Returns (status, the key's name or "")."""
    from datetime import date

    from bob import manage_logs as ml
    from bob import ssh_keys as K
    from bob.tui import _chrome
    from bob.tui import switch as _switch
    from bob.tui.cron import _curses_choice_screen
    kinds = K.offered_kinds()
    choice = _curses_choice_screen(stdscr, t, _title(t, t("ssh_keys_ui.menu.keys"), t("ssh_keys_ui.new_title")),
                                   t("ssh_keys_ui.new_kind"), [t("ssh_keys_ui.kind." + k) for k in kinds], 0)
    if choice is None:
        return "", ""
    kind = kinds[choice]
    usage = ml._context_input(stdscr, t, None, t("ssh_keys_ui.new_usage"))
    if usage is None:
        return "", ""
    name = ml._context_input(stdscr, t, None, t("ssh_keys_ui.new_name"), default=K.proposed_name(kind, usage, home))
    if not name:
        return "", ""
    comment = ml._context_input(stdscr, t, None, t("ssh_keys_ui.new_comment"),
                                default=K.proposed_comment(usage, date.today().isoformat()))
    if comment is None:
        return "", ""
    name = name.strip()
    try:
        K.check_new(name, comment, home)
        argv = K.keygen_command(kind, name, comment, home)
    except K.SshKeyError as exc:
        return _chrome.refused(t("ssh_keys_ui.err." + exc.key, **exc.vars)), ""
    if not _chrome.ask_confirm(stdscr, curses, t, t("ssh_keys_ui.new_confirm", command=_shown(argv, home))):
        return _chrome.info(t("ssh_keys_ui.new_cancelled")), ""
    try:
        K.ensure_ssh_dir(home)
    except K.SshKeyError as exc:
        return _chrome.refused(t("ssh_keys_ui.err." + exc.key, **exc.vars)), ""
    code, err = _switch._as_root(stdscr, argv, paused=t("ssh_keys_ui.paused", command=_shown(argv, home)))
    key = next((k for k in K.keys(home, agent=False).keys if k.name == name), None)
    if code != 0 or key is None or not key.blob or key.private is None:
        return _chrome.refused(t("ssh_keys_ui.new_failed", code=code, error=err or "—")), ""
    try:
        K.record_key(home, key, usage)
    except K.SshKeyError as exc:
        # The key exists: not a refusal, but BOB's word on it is missing.
        return _chrome.info(t("ssh_keys_ui.new_not_recorded", name=name,
                              why=t("ssh_keys_ui.err." + exc.key, **exc.vars))), name
    said = t("ssh_keys_ui.new_done", name=name, fingerprint=key.fingerprint)
    if key.passphrase is False:
        said += " " + t("ssh_keys_ui.new_no_passphrase")
    return _chrome.done(said), name


def _shown(argv: "list[str]", home=None) -> str:
    """The command as a shell would take it back, the tool by its name, the
    home said ~ (the same file for this account's shell)."""
    import shlex
    prefix = str(home) + "/" if home else None
    words = [argv[0].rsplit("/", 1)[-1]]
    for arg in argv[1:]:
        if prefix and arg.startswith(prefix):
            words.append("~/" + shlex.quote(arg[len(prefix):]))
        else:
            words.append(shlex.quote(arg))
    return " ".join(words)


# ── the keys allowed into this account (step 5) ──────────────────────────────

def allowed_rows(t, entries, own: "dict[bytes, str]") -> "list[tuple[str, str]]":
    from bob import ssh_keys as K
    rows = []
    for e in entries:
        if not e.blob:
            rows.append((f"  {e.line:>3}  " + t("ssh_keys_ui.allowed_unread"), "warn"))
            continue
        mark = "🔒" if e.options else " "
        mine = t("ssh_keys_ui.allowed_own", name=own[e.blob]) if e.blob in own else ""
        kind = _KIND_NAME.get(K.kind_of(e.algo), e.algo)
        rows.append([f"{e.line:>3}", f"{mark} {kind}", e.comment or t("ssh_keys_ui.no_comment"), mine])
    # v0.50.0 — in columns: the type (a fixed 10 before), the comment, whose.
    from bob import _columns
    laid = iter(_columns.table([r for r in rows if isinstance(r, list)]))
    return [("  " + next(laid), "body") if isinstance(r, list) else r for r in rows]


def allowed_sheet(t, e, own: "dict[bytes, str]", record: "dict | None") -> "list[tuple[str, str]]":
    """One line of authorized_keys: the key, its options, whose it is when known."""
    lines = [("  " + t("ssh_keys_ui.allowed_line", line=e.line), "info"), ("", "body")]
    if not e.blob:
        lines.append(("  " + t("ssh_keys_ui.allowed_unread"), "warn"))
        lines.append(("  " + e.raw.strip()[:200], "verbatim"))
        return lines
    from bob import ssh_keys as K
    lines.append((f"  {_label(t, 'type')} {_KIND_NAME.get(K.kind_of(e.algo), e.algo)}"
                  + (f", {K.bits_of(e.algo, e.blob)} bits" if K.bits_of(e.algo, e.blob) else ""), "body"))
    lines.append((f"  {_label(t, 'fingerprint')} {e.fingerprint}", "body"))
    lines.append((f"  {_label(t, 'comment')} {e.comment or t('ssh_keys_ui.no_comment')}", "body"))
    lines.append(("", "body"))
    lines.append(("  " + t("ssh_keys_ui.head_options"), "title"))
    for opt in e.options:
        lines.append(("  " + opt, "verbatim"))
    if not e.options:
        lines.append(("  " + t("ssh_keys_ui.no_options"), "warn"))
    lines.append(("", "body"))
    if e.blob in own:
        lines.append(("  " + t("ssh_keys_ui.allowed_own_long", name=own[e.blob]), "body"))
    if record:
        lines.append(("  " + t("ssh_keys_ui.made_by_bob", date=_record_date(t, record["created"]),
                                account=record["account"], host=record["host"]), "body"))
    if e.blob not in own and not record:
        lines.append(("  " + t("ssh_keys_ui.allowed_whose"), "info"))
    lines.append(("  " + t("ssh_keys_ui.allowed_effect"), "info"))
    return lines


def _own_blobs(home) -> "dict[bytes, str]":
    from bob import ssh_keys as K
    return {k.blob: k.name for k in K.keys(home, agent=False).keys if k.blob}


def _allowed_file():
    from bob import config_files as C
    return next(f for f in C.files("ssh") if f.role == "own_keys" and f.path.name == "authorized_keys")


def allowed_list(stdscr, curses, t, has_color) -> str:
    """The lines of ~/.ssh/authorized_keys; Enter shows one, n adds a key, d removes one."""
    from bob import ssh_keys as K
    from bob.tui import _chrome, _help
    from bob.tui import fixlog as _fl
    home = K._home()
    cursor, status = 0, ""
    while True:
        entries, state = K.allowed(home)
        own = _own_blobs(home)
        rows = allowed_rows(t, entries, own)
        body = [("  " + t("ssh_keys_ui.allowed_head"), "info"), ("", "body")]
        first = len(body)
        if state != "read":
            body.append(("  " + t("ssh_keys_ui.allowed_" + state), "warn" if state == "unreadable" else "info"))
        elif not rows:
            body.append(("  " + t("ssh_keys_ui.allowed_none"), "info"))
        body += rows
        h, w = stdscr.getmaxyx()
        tail = [("", "body"), ("  " + t("ssh_keys_ui.allowed_legend"), "info")]
        cursor = min(cursor, max(0, len(rows) - 1))
        at = first + cursor if rows else None
        _fl._draw(stdscr, curses, t, _title(t, t("ssh_keys_ui.menu.allowed")), body + _fl._wrap(tail, w),
                  _ALLOWED_KEYS, has_color, 0, at, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _ALLOWED_KEYS)
        if _help.handled(act, stdscr, curses, t, has_color, "ssh_allowed"):
            continue
        if act == _keys.BACK:
            return ""
        entry = entries[cursor] if rows else None
        if act in (_keys.MOVE, _keys.PAGE, _keys.EDGE) and rows:
            body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, _ALLOWED_KEYS, w))
            idx = list(range(first, first + len(rows)))
            cursor = idx.index(_fl._move(curses, act, ch, first + cursor, idx, body_h))
        elif act == _keys.SELECT and entry:
            record = K.read_registry(home)[0].get(entry.fingerprint) if entry.blob else None
            while True:
                got = _fl._read(stdscr, curses, t, _title(t, t("ssh_keys_ui.menu.allowed"), str(entry.line)),
                                _fl._wrap(allowed_sheet(t, entry, own, record), stdscr.getmaxyx()[1]),
                                _ALLOWED_SHEET_KEYS, has_color,
                                status, topic="ssh_allowed_line")
                status = ""
                if got == _keys.BACK:
                    break
                if got == _keys.DELETE:
                    status = _allowed_remove(stdscr, curses, t, entry)
                    break
        elif act == _keys.DELETE and entry:
            status = _allowed_remove(stdscr, curses, t, entry)
        elif act == _keys.NEW:
            status = _allowed_add(stdscr, curses, t, has_color)


def _write_allowed(t, change, done_key: str, **done_vars) -> str:
    """Read the file, compute the new text with *change*, write it as an edit
    is (checked by ssh-keygen first, the former text kept as a copy when
    copies are kept). What the write says (a journal not written) goes into
    the status — printed, it would scroll the terminal under the screen."""
    from bob import config_files as C
    from bob import ssh_keys as K
    from bob.tui import _chrome
    f = _allowed_file()
    try:
        current = C._read(f.path) if f.state == "readable" else b""
        links = os.stat(f.path).st_nlink if current else 1
    except FileNotFoundError:
        links = 1
    except OSError as exc:
        return _chrome.refused(t("ssh_keys_ui.err.allowed_unreadable", error=exc.strerror or str(exc)))
    if links > 1:      # written by a rename, its other names would keep the former text
        return _chrome.refused(t("ssh_keys_ui.err.hard_linked", count=links))
    try:
        new = change(current)
    except K.SshKeyError as exc:
        return _chrome.refused(t("ssh_keys_ui.err." + exc.key, **exc.vars))
    said: "list[str]" = []
    try:
        out = C.write_own(f, current, new, t, say=said.append)
    except C.ConfigError as exc:
        return _chrome.refused(t(f"config_files.err.{exc.key}", **exc.vars))
    if out.kind == "written":
        text = t(done_key, **done_vars) + (" " + t("config_ui.copy_kept") if out.copy else "")
        return _chrome.done(" ".join([text] + [x.strip() for x in said]))
    if out.kind == "changed":
        return _chrome.refused(t("ssh_keys_ui.err.line_moved"))
    return _chrome.refused(t("ssh_keys_ui.not_written", why=" ".join(out.lines) or out.kind))


def offer_rows(t, offers) -> "list[str]":
    """The keys offered, in columns: type, comment, where it is, fingerprint."""
    from bob import _columns
    from bob import ssh_keys as K
    table = []
    for o in offers:
        where = [t("ssh_keys_ui.offer_in_ssh", name=o.name)] if o.name else []
        if o.in_agent:
            where.append(t("ssh_keys_ui.offer_in_agent"))
        if o.allowed:
            where.append(t("ssh_keys_ui.offer_allowed"))
        table.append([_KIND_NAME.get(K.kind_of(o.algo), o.algo), o.comment or t("ssh_keys_ui.no_comment"),
                      ", ".join(where), o.fingerprint])
    return _columns.table(table) if table else []


def choose_keys(stdscr, curses, t, has_color, title: str, head: str, *, many: bool,
                allowed_blobs: "set[bytes]", topic: str) -> "list[str] | str | None":
    """v0.50.0 (asked by the user, 11 December 2026) — the keys this account
    can allow, chosen in a list (~/.ssh, then the agent's); the lines to write,
    ``pick.OTHER`` for "Paste a line…", None on Esc."""
    from bob import ssh_keys as K
    from bob.tui import pick
    offers, agent_state = K.offers(K._home(), allowed_blobs)
    tail = []
    if agent_state not in ("listed", "empty"):
        tail.append(("  " + t(f"ssh_keys_ui.offer_agent_{agent_state}"), "info"))
    if not offers:
        tail.append(("  " + t("ssh_keys_ui.offer_none"), "info"))
    got = pick.choose(stdscr, curses, t, has_color, title, head, offer_rows(t, offers), many=many,
                      other=t("ssh_keys_ui.offer_paste"),
                      unavailable={i for i, o in enumerate(offers) if o.allowed}, tail=tail, topic=topic)
    if got is None or got == pick.OTHER:
        return got
    return [offers[i].line for i in got]


def _allowed_add(stdscr, curses, t, has_color) -> str:
    """n: the keys BOB can offer (v0.50.0), several at once; the last row
    pastes a line, as before."""
    from bob import manage_logs as ml
    from bob import ssh_keys as K
    from bob.tui import _chrome, pick
    entries, _state = K.allowed(K._home())
    got = choose_keys(stdscr, curses, t, has_color, _title(t, t("ssh_keys_ui.menu.allowed"), t("ssh_keys_ui.offer_title")),
                      t("ssh_keys_ui.offer_head"), many=True,
                      allowed_blobs={e.blob for e in entries if e.blob}, topic="ssh_allow_pick")
    if got is None:
        return ""
    if got != pick.OTHER:
        chosen = [K.parse_allowed(line) for line in got]
        named = ", ".join(f"{e.fingerprint} ({e.comment or t('ssh_keys_ui.no_comment')})" for e in chosen)
        if not _chrome.ask_confirm(stdscr, curses, t, t("ssh_keys_ui.offer_confirm", count=len(chosen), keys=named)):
            return _chrome.info(t("ssh_keys_ui.nothing_written"))
        return _write_allowed(t, lambda current: K.added_lines(current, got), "ssh_keys_ui.offer_added",
                              count=len(chosen), keys=", ".join(e.fingerprint for e in chosen))
    typed = ml._context_input(stdscr, t, None, t("ssh_keys_ui.allowed_add_prompt"))
    if not typed or not typed.strip():
        return ""
    entry = K.parse_allowed(typed)
    if entry is None or not entry.blob:
        return _chrome.refused(t("ssh_keys_ui.err.not_a_key"))
    question = t("ssh_keys_ui.allowed_add_confirm", fingerprint=entry.fingerprint,
                 comment=entry.comment or t("ssh_keys_ui.no_comment"))
    if not _chrome.ask_confirm(stdscr, curses, t, question):
        return _chrome.info(t("ssh_keys_ui.nothing_written"))
    return _write_allowed(t, lambda current: K.added_text(current, typed), "ssh_keys_ui.allowed_added",
                          fingerprint=entry.fingerprint)


def _allowed_remove(stdscr, curses, t, entry) -> str:
    """d: a confirmation of its own — removing a key can lock someone out —
    and a second one, always: v0.47.0 (external review) — SSH_CONNECTION,
    once asked for, is not kept by sudo's or doas's default environment, and
    a session inside tmux or screen does not carry it."""
    from bob import ssh_keys as K
    from bob.tui import _chrome
    what = entry.fingerprint or t("ssh_keys_ui.allowed_unread")
    if not _chrome.ask_confirm(stdscr, curses, t, t("ssh_keys_ui.allowed_remove_confirm", line=entry.line,
                                                    what=what)):
        return _chrome.info(t("ssh_keys_ui.nothing_written"))
    if not _chrome.ask_confirm(stdscr, curses, t, t("ssh_keys_ui.allowed_remove_ssh")):
        return _chrome.info(t("ssh_keys_ui.nothing_written"))
    return _write_allowed(t, lambda current: K.removed_text(current, entry.line, entry.blob),
                          "ssh_keys_ui.allowed_removed", line=entry.line, what=what)


# ── this host's keys (step 6; read, and d deletes — root-served) ─────────────

def host_sheet(t, key) -> "list[tuple[str, str]]":
    """A host key: what clients compare the first time they connect."""
    lines = [(f"  {_label(t, 'type')} {type_text(t, key)}", "body"),
             (f"  {_label(t, 'fingerprint')} {key.fingerprint or t('ssh_keys_ui.fingerprint_unread')}",
              "body" if key.fingerprint else "warn"),
             (f"  {_label(t, 'comment')} {key.comment or t('ssh_keys_ui.no_comment')}", "body")]
    if key.mismatch:
        lines.append(("  " + t("ssh_keys_ui.mismatch", name=key.name), "warn"))
    lines.append(("", "body"))
    lines.append(("  " + t("ssh_keys_ui.head_files"), "title"))
    files = [facts for facts in (key.private, key.public, key.certificate) if facts is not None]
    for facts, line in zip(files, _files_laid(t, files, None), strict=True):
        lines.append((line, "body" if facts.readable else "warn"))
    if key.private is None:
        lines.append(("  " + t("ssh_keys_ui.host_no_private"), "warn"))
    elif key.passphrase is None:
        lines.append(("  " + t("ssh_keys_ui.host_private_unread"), "info"))
    lines.append(("", "body"))
    lines.append(("  " + t("ssh_keys_ui.host_compared"), "info"))
    lines.append(("  " + t("ssh_keys_ui.host_not_measured"), "info"))
    return lines


def _delete_host_keys(stdscr, curses, t, has_color, keys) -> str:
    """d: delete host keys from /etc/ssh, chosen in the list (pick, many); a
    restorable copy of each kept first (root). Deleting a host key changes the
    host's ssh identity — the confirmation says so. v0.58.0 (user, 21 December
    2026)."""
    from bob import _names
    from bob import config_files as C
    from bob.tui import _chrome, pick
    from bob.tui.config import _asker
    targets = [k for k in keys if C.is_deletable_host_key(k.name)]
    if not targets:
        return _chrome.info(t("ssh_keys_ui.no_host_key_to_delete"))
    items = [_names.mark(k.name) for k in targets]
    chosen = pick.choose(stdscr, curses, t, has_color, _title(t, t("ssh_keys_ui.menu.host")),
                         t("ssh_keys_ui.delete_host_keys_head"), items, many=True, topic="delete_host_keys")
    if not chosen:
        return ""
    picked = [targets[i] for i in chosen]
    if not _chrome.ask_confirm(stdscr, curses, t, t("ssh_keys_ui.delete_host_keys_confirm", count=len(picked))):
        return ""
    said: "list[str]" = []
    done: "list[str]" = []
    failed: "list[str]" = []
    for k in picked:
        try:
            out = C.remove_host_key(k.name, t, ask=_asker(stdscr, t), say=said.append)
        except C.ConfigError as exc:
            failed.append(t("config_files.err." + exc.key, **exc.vars)
                          + (_keys.root_hint(t) if exc.key == "needs_root" else ""))
            continue
        if out.kind == "deleted":
            done.append(k.name)
        elif out.kind == "refused_team":
            pass  # its reason is in `said`, written to the team journal
        else:
            failed.append(t("ssh_keys_ui.host_delete_failed", name=k.name, reason="; ".join(out.lines)))
    parts: "list[str]" = []
    if done:
        parts.append(t("ssh_keys_ui.host_deleted", count=len(done)))
    parts += [x.strip() for x in said]
    parts += failed
    text = " ".join(p for p in parts if p)
    if done:
        return _chrome.done(text)
    return _chrome.refused(text) if text else ""


def host_list(stdscr, curses, t, has_color) -> str:
    """The host's keys in /etc/ssh; Enter shows one, d deletes chosen ones
    (a restorable copy kept first)."""
    from bob import ssh_keys as K
    from bob.tui import _chrome, _help
    from bob.tui import fixlog as _fl
    keys, state = K.host_keys()
    cursor, status = 0, ""
    while True:
        body = [("  " + t("ssh_keys_ui.host_head", path=str(K.HOST_DIR)), "info"), ("", "body")]
        first = len(body)
        # v0.50.0 — in columns (fixed 24 and 18 before).
        from bob import _columns
        rows = [("  " + line, "warn" if k.mismatch else "body") for k, line in zip(
            keys, _columns.table([[k.name, type_text(t, k), k.fingerprint or ""] for k in keys]), strict=True)]
        if state != "read":
            body.append(("  " + t("ssh_keys_ui.host_" + state), "warn" if state == "unreadable" else "info"))
        elif not rows:
            body.append(("  " + t("ssh_keys_ui.host_none"), "info"))
        body += rows
        h, w = stdscr.getmaxyx()
        tail = [("", "body"), ("  " + t("ssh_keys_ui.host_legend"), "info")]
        cursor = min(cursor, max(0, len(rows) - 1))
        _fl._draw(stdscr, curses, t, _title(t, t("ssh_keys_ui.menu.host")), body + _fl._wrap(tail, w),
                  _HOST_KEYS, has_color, 0, first + cursor if rows else None, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _HOST_KEYS)
        if _help.handled(act, stdscr, curses, t, has_color, "ssh_host"):
            continue
        if act == _keys.BACK:
            return ""
        if act in (_keys.MOVE, _keys.PAGE, _keys.EDGE) and rows:
            body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, _HOST_KEYS, w))
            idx = list(range(first, first + len(rows)))
            cursor = idx.index(_fl._move(curses, act, ch, first + cursor, idx, body_h))
        elif act == _keys.DELETE and rows:
            # v0.58.0 (user, 21 December 2026) — delete host keys from /etc/ssh,
            # chosen in the list; a restorable copy of each kept first (root).
            status = _delete_host_keys(stdscr, curses, t, has_color, keys)
            keys, state = K.host_keys()
            cursor = 0
        elif act == _keys.SELECT and rows:
            key = keys[cursor]
            while _fl._read(stdscr, curses, t, _title(t, t("ssh_keys_ui.menu.host"), key.name),
                            _fl._wrap(host_sheet(t, key), stdscr.getmaxyx()[1]),
                            _HOST_SHEET_KEYS, has_color, topic="ssh_host") != _keys.BACK:
                pass
