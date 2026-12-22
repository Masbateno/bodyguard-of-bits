"""v0.48.0 (B-071) — the assisted edit of an SSH file in bob --manage-config:
``a`` in the view of an sshd file (a form by groups) or of an ssh file (its
Host blocks, then one block's form). The engine is ``bob/ssh_assist.py``.

Every field shows what this file says, what sshd applies (``sshd -T``) and
the version's default, measured when the form opens; ``i`` opens the field's
panel (B-070). ``w`` shows what will be written (the difference, what will
win, what may cut the access) before anything is; the write goes through
``config_files.edit`` (root re-reads the file, ``sshd -t``, a copy, the
admin journal). For sshd, the reload arms the timed rollback first.
"""

from __future__ import annotations

import difflib
import os
import time

from bob import _columns, _names
from bob.tui import _keys

_FORM_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.FIELD_REMOVE, _keys.KNOWLEDGE, _keys.FORM_WRITE,
                                 _keys.HELP) + _keys.NESTED_EXIT
_BLOCKS_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.labelled(_keys.NEW, "block"), _keys.HELP) + _keys.NESTED_EXIT
_REVIEW_KEYS = (_keys.CONFIRM,) + _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT
_REVIEW_REFUSED_KEYS = _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT
_KEEP_KEYS = (_keys.CONFIRM, _keys.ROLLBACK_NOW) + _keys.NESTED_EXIT


def _title(t, path: str, *more: str) -> str:
    parts = [t("config_ui.title"), path, t("ssh_assist_ui.title")] + list(more)
    return "  ›  ".join(parts)


def _caller() -> "tuple[str, set[str]]":
    """The account BOB acts for and its groups (a seam for the tests): the
    child is that account; a root without one is root."""
    import grp
    import pwd
    name = pwd.getpwuid(os.getuid()).pw_name
    groups = {grp.getgrgid(g).gr_name for g in os.getgroups() if _has_group(g)}
    groups.add(grp.getgrgid(os.getgid()).gr_name if _has_group(os.getgid()) else "")
    groups.discard("")
    return name, groups


def _has_group(gid: int) -> bool:
    import grp
    try:
        grp.getgrgid(gid)
        return True
    except KeyError:
        return False


def _shown(values) -> str:
    return " ".join(values) if values else "—"


def _laid(rows: "list[tuple[str, str]]", width: int, pickable) -> "tuple[list[tuple[str, str]], list[int]]":
    """*rows* wrapped, never cut (a long ListenAddress or IdentityFile went
    past the edge, measured on the workstation, 5 December 2026); the body
    and where each selectable row (*pickable(text, kind)*) starts."""
    from bob.tui import fixlog as _fl
    body: "list[tuple[str, str]]" = []
    starts: "list[int]" = []
    for text, kind in rows:
        if pickable(text, kind):
            starts.append(len(body))
        body.extend(_fl._wrap([(text, kind)], width))
    return body, starts


def _field_pick(text: str, kind: str) -> bool:
    return kind == "body" and bool(text.strip())


# --------------------------------------------------------------------------
# The form's rows
# --------------------------------------------------------------------------

def _field_row(t, n: int, d, here: "list[str]", applied, default, pending, blocks: int, found=None):
    """One field's row (bob/_columns.py), laid out with the others by
    the caller. v0.50.0 — the applied value in the colour of the audit's
    verdict on it (*found*: the audit's findings now), the file's value too
    when it is the one applied; the default never (nothing measured there)."""
    from bob import config_files as C
    from bob._columns import Cell, Row
    measured = applied is not _UNMEASURED and bool(applied)
    tone = C.verdict(found, d.findings) if measured else None
    same = measured and [v.lower() for v in here] == [v.lower() for v in applied]
    cells: "list[Cell | None]" = [Cell(t("ssh_assist_ui.here"), _shown(here), tone if same else None)]
    if applied is _UNMEASURED:
        cells.append(Cell(t("ssh_assist_ui.applied"), "—"))
    elif applied is not None:
        cells.append(Cell(t("ssh_assist_ui.applied"), _shown(applied), tone))
    else:
        cells.append(None)
    if default is not None:
        cells.append(Cell(t("ssh_assist_ui.default"), default if isinstance(default, str) else _shown(default)))
    tail = []
    if blocks:
        tail.append(t("ssh_assist_ui.in_blocks", count=blocks))
    if pending is not _UNSET:
        tail.append("→ " + (t("ssh_assist_ui.removed") if pending is None else " ".join(pending)))
    return Row(f"  {n:>2}  {d.name}", tuple(cells), "  ".join(tail))



_UNSET = object()
#: sshd's applied value not measured: "—" on every field (the note above
#: the fields says why) — never left out without a word.
_UNMEASURED = object()


def server_rows(t, text: str, answers: dict, applied: "dict | None", defaults: "dict | None", found=None):
    """(rows, the directive behind each selectable row); *found*: the
    audit's findings now, for the colour of the applied values."""
    from bob import ssh_assist as A
    from bob import ssh_knowledge as K
    rows: list = []
    picks = []
    n = 0
    for group, names in A.SERVER_GROUPS:
        rows.append(("  " + t(f"ssh_assist_ui.group.{group}"), "title"))
        for name in names:
            d = K.lookup("sshd", name)
            cur = A.current(text, d)
            n += 1
            rows.append(_field_row(t, n, d, cur.values,
                                   applied.get(d.key, []) if applied is not None else _UNMEASURED,
                                   defaults.get(d.key, []) if defaults is not None else None,
                                   answers.get(d.key, _UNSET), len(cur.in_blocks), found))
            picks.append(d)
        rows.append(("", "body"))
    rows.append(("  " + t("ssh_assist_ui.read_only", names=", ".join(A.SERVER_READ_ONLY)), "info"))
    return _columns.laid(rows), picks


def _unmeasured_head(t, notes: "list[str]") -> "list[tuple[str, str]]":
    """What the form could not measure, said above its fields (v0.48.0:
    measured on Ubuntu 26.04, the note was only on the review while the form's
    intro promised the applied value)."""
    lines = [("  " + t(f"ssh_assist_ui.not_measured.{note}"), "warn") for note in notes]
    return lines + [("", "body")] if lines else []


def _measured(side: str, main: "str | None"):
    """(applied, defaults, what was not measured): sshd -T and its default,
    as the calling account (B-070)."""
    from bob import ssh_knowledge as K
    notes = []
    dm = K.defaults(side)
    defaults = dm.values if dm.ok else None
    if not dm.ok:
        notes.append(dm.reason)
    applied = None
    if side == "sshd" and main:
        am = K.applied_host()
        applied = am.values if am.ok else None
        if not am.ok:
            notes.append(am.reason)
    return applied, defaults, notes


# --------------------------------------------------------------------------
# A value typed
# --------------------------------------------------------------------------

def _ask_value(stdscr, curses, t, has_color, title: str, d, current: "list[str]") -> "list[str] | None":
    """The value typed for *d*, split as its kind wants; None: cancelled.
    Raises ValueError with the refusal's text. v0.50.0 — a closed set
    (yes/no, a choice) is chosen in a list (bob/tui/pick.py)."""
    from bob import manage_logs as ml
    from bob import ssh_assist as A
    if d.kind in ("yesno", "choice") and d.values and d.many != "append":
        from bob.tui import pick
        return pick.value(stdscr, curses, t, has_color, title, d.name, d.values, current, topic="pick_value")
    hint = ", ".join(d.values) if d.values else t(f"ssh_assist_ui.kind.{d.kind}")
    typed = ml._context_input(stdscr, t, None, t("ssh_assist_ui.value_prompt", name=d.name, hint=hint),
                              " ".join(current))
    if typed is None or not typed.strip():
        return None
    values = typed.split() if d.many == "append" or d.kind == "patterns" else [typed.strip()]
    why = A.check_value(d, values)
    if why:
        raise ValueError(t(f"ssh_assist_ui.bad.{why}", name=d.name, value=typed.strip()))
    return values


# --------------------------------------------------------------------------
# The review: what will be written, what will win, what may cut the access
# --------------------------------------------------------------------------

def diff_lines(old: str, new: str, path: str) -> "list[tuple[str, str]]":
    out = []
    for ln in difflib.unified_diff(old.splitlines(), new.splitlines(), path, path, lineterm="", n=2):
        if ln.startswith(("---", "+++")):
            continue
        kind = "alert" if ln.startswith("-") else "ok" if ln.startswith("+") else "verbatim"
        out.append(("    " + _names.as_is(ln), kind))      # v0.50.0 — the file's text, as it is
    return out


def review_lines(t, side: str, path: str, old: str, new: str, effective: dict, wanted: dict,
                 risks: list, notes: "list[str]", own: bool = False) -> "list[tuple[str, str]]":
    """The review before a write."""
    from bob import ssh_knowledge as K
    body = [("  " + t("ssh_assist_ui.review_head", path=path), "title"), ("", "body")]
    body += diff_lines(old, new, path) or [("    " + t("ssh_assist_ui.no_change"), "info")]
    if effective:
        body += [("", "body"), ("  " + t(f"ssh_assist_ui.after_head.{side}"), "title")]
        for key, values in wanted.items():
            d = K.lookup(side, key)
            got, where = effective.get(d.key, (None, "unknown"))
            if where == "unknown":
                body.append(("    " + t("ssh_assist_ui.after.unknown", name=d.name), "warn"))
            elif where == "default":
                body.append(("    " + t("ssh_assist_ui.after.default", name=d.name, value=_shown(got)), "body"))
            else:
                _line, file, number = where.split(":", 2)
                mine = file == path
                if values is not None and not mine:
                    body.append(("    " + t("ssh_assist_ui.after.beaten", name=d.name, value=_shown(got),
                                            where=f"{file}:{number}"), "alert"))
                else:
                    body.append(("    " + t("ssh_assist_ui.after.line", name=d.name, value=_shown(got),
                                            where=f"{file}:{number}"), "body"))
        body.append(("    " + t("ssh_assist_ui.after_computed"), "info"))
    if risks:
        body += [("", "body"), ("  " + t("ssh_assist_ui.risks_head"), "title")]
        for r in risks:
            tone = {"refuse": "alert", "confirm": "warn"}.get(r.level, "info")
            body.append(("    " + t(f"ssh_assist_ui.risk.{r.key}", **r.vars), tone))
    for note in notes:
        body.append(("  " + t(f"ssh_assist_ui.not_measured.{note}"), "info"))
    checker = "sshd -t" if side == "sshd" else "ssh -G"
    body += [("", "body"), ("  " + t("ssh_assist_ui.review_foot." + ("own" if own else "root"), checker=checker),
                            "info")]
    return body


# --------------------------------------------------------------------------
# The write, then (sshd) the reload with the rollback armed
# --------------------------------------------------------------------------

def _write(stdscr, curses, t, f, base: str, new: str):
    """*new* written through config_files.edit, on the text the form read:
    a file changed since is never overwritten (the editor BOB gives
    config_files compares the two, and fails)."""
    from bob import config_files as C
    from bob.tui import config as screen

    def editor(argv) -> int:
        target = argv[-1]
        with open(target, "rb") as fh:
            now = fh.read()
        if now != base.encode("utf-8"):
            return 1            # changed since the form read it: nothing written
        with open(target, "wb") as fh:
            fh.write(new.encode("utf-8"))
        return 0
    said: "list[str]" = []
    try:
        if f.own:       # the account's own file: as B-069 writes one (config_files.write_own)
            return C.write_own(f, base.encode("utf-8"), new.encode("utf-8"), t, say=said.append), said
        out = C.edit(f, t, run_editor=editor, ask=screen._asker(stdscr, t), say=said.append)
    except C.ConfigError as exc:
        return None, [t(f"config_files.err.{exc.key}", **exc.vars)]
    return out, said


def _keep_screen(stdscr, curses, t, has_color, f, armed: dict) -> str:
    """After sshd's reload: y keeps the change (asked from a new
    connection), n gives the former text back now; Esc leaves, and the
    rollback runs at its time."""
    from bob import config_files as C
    from bob.tui import _chrome, _help
    from bob.tui import fixlog as _fl
    deadline = time.strftime("%H:%M:%S", time.localtime(time.time() + armed["seconds"]))
    body = []
    if armed.get("code") not in (0, None):
        body.append(("  " + t("ssh_assist_ui.reload_failed", code=armed["code"], last=armed.get("last", "")), "alert"))
    elif armed.get("code") == 0:
        body.append(("  " + t("ssh_assist_ui.reloaded"), "ok"))
    else:
        body.append(("  " + t("ssh_assist_ui.socket_applies"), "info"))
    body += [("", "body"),
             ("  " + t("ssh_assist_ui.keep_ask", seconds=armed["seconds"], deadline=deadline), "warn"),
             ("", "body"),
             ("  " + t(f"ssh_assist_ui.armed_how.{armed['how']}"), "info")]
    body = _fl._wrap(body, stdscr.getmaxyx()[1])
    while True:
        # Not the form's title: e and a restored copy come here too.
        title = "  ›  ".join([t("config_ui.title"), str(f.path), t("config_ui.rollback_title")])
        _fl._draw(stdscr, curses, t, title, body, _KEEP_KEYS, has_color, 0, None, "")
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _KEEP_KEYS)
        if _help.handled(act, stdscr, curses, t, has_color, "ssh_assist_keep"):
            continue
        if act == _keys.CONFIRM:
            if C.rollback_keep(armed["token"]):
                return _chrome.done(t("ssh_assist_ui.kept", path=str(f.path)))
            return _chrome.refused(t("ssh_assist_ui.too_late", path=str(f.path)))
        if act == _keys.ROLLBACK_NOW:
            got = C.rollback_now(armed["token"])
            text = t(f"ssh_assist_ui.now.{got}", path=str(f.path))
            return _chrome.done(text) if got == "done" else _chrome.refused(text)
        if act == _keys.BACK:
            return _chrome.info(t("ssh_assist_ui.left_armed", deadline=deadline))


def _after_write(stdscr, curses, t, has_color, f, out, said) -> str:
    from bob.tui import _chrome
    if out is None:
        return _chrome.refused(" ".join(said))
    if out.kind == "editor":
        return _chrome.refused(t("ssh_assist_ui.changed_meanwhile", path=str(f.path)))
    if out.kind == "refused":
        from bob import config_files as C
        hint = C.refusal_hint(f.tool, out.lines, t)
        return _chrome.refused(t("ssh_assist_ui.refused", path=str(f.path), said="; ".join(out.lines))
                               + (" " + hint if hint else ""))
    if out.kind == "changed":
        return _chrome.refused(t("ssh_assist_ui.changed_meanwhile", path=str(f.path)))
    if out.kind == "unchanged":
        return _chrome.info(t("config_ui.unchanged", path=str(f.path)))
    if out.kind == "refused_team":
        return _chrome.refused(" ".join(s.strip() for s in said) or t("config_ui.not_written", path=str(f.path)))
    if out.kind != "written":
        return _chrome.refused(t("config_ui.failed", path=str(f.path), reason="; ".join(out.lines)))
    done = " ".join([t("config_ui.written", path=str(f.path))] + [x.strip() for x in said])
    if f.kind != "sshd":
        return _chrome.done(done)
    return guarded_reload(stdscr, curses, t, has_color, f, done)


def guarded_reload(stdscr, curses, t, has_color, f, done: str) -> str:
    """sshd's reload after any write of one of its files from
    --manage-config — the form's, e's, a copy restored (decided with the
    user, 5 December 2026: the same rollback for every sshd file) — with
    the timed rollback armed first, then the keep-or-give-back screen."""
    from bob import config_files as C
    from bob.tui import _chrome
    command, note = C.reload_command(f.tool)
    if command is None and note != "reload_socket":
        return _chrome.done(done + " " + t(f"config_files.{note}") + " " + t("ssh_assist_ui.no_rollback"))
    if command is not None:
        question = t("ssh_assist_ui.reload_ask", command=" ".join(command), seconds=C.load_settings().rollback)
    else:
        question = t("ssh_assist_ui.arm_ask", seconds=C.load_settings().rollback)
    if not _chrome.ask_confirm(stdscr, curses, t, question):
        return _chrome.done(done + " " + t("ssh_assist_ui.not_reloaded"))
    try:
        armed = C.reload_guarded(f.tool, str(f.path), command or [])
    except C.ConfigError as exc:
        return _chrome.refused(done + " " + t(f"config_files.err.{exc.key}", **exc.vars))
    except OSError as exc:
        # Root's answer lost (a refused request, a collector gone, a journal
        # that could not be written): whether the timer was armed and sshd
        # reloaded is not known here — said, with where to look.
        return _chrome.refused(done + " " + t("ssh_assist_ui.reload_unknown", reason=str(exc)))
    return _keep_screen(stdscr, curses, t, has_color, f, armed)


def _review_and_write(stdscr, curses, t, has_color, f, side: str, base: str, new: str, wanted: dict,
                      effective: dict, risks: list, notes: "list[str]") -> "str | None":
    """The review; y writes (after each risk that asks its own
    confirmation). None: back to the form."""
    from bob.tui import _chrome, _help
    from bob.tui import fixlog as _fl
    refused = any(r.level == "refuse" for r in risks)
    keys = _REVIEW_REFUSED_KEYS if refused or new == base else _REVIEW_KEYS
    body = _fl._wrap(review_lines(t, side, str(f.path), base, new, effective, wanted, risks, notes, f.own),
                     stdscr.getmaxyx()[1])
    if refused:
        body += [("", "body"), ("  " + t("ssh_assist_ui.refused_risk"), "alert")]
    while True:
        act = _fl._read(stdscr, curses, t, _title(t, str(f.path), t("ssh_assist_ui.review")), body, keys,
                        has_color, topic="ssh_assist_review")
        if act == _keys.BACK:
            return None
        if act == _keys.CONFIRM:
            for r in risks:
                if r.level == "confirm" and not _chrome.ask_confirm(
                        stdscr, curses, t, t(f"ssh_assist_ui.confirm.{r.key}", **r.vars)):
                    return _chrome.info(t("config_ui.not_written", path=str(f.path)))
            out, said = _write(stdscr, curses, t, f, base, new)
            return _after_write(stdscr, curses, t, has_color, f, out, said)
        _help.handled(act, stdscr, curses, t, has_color, "ssh_assist_review")


# --------------------------------------------------------------------------
# The server's form
# --------------------------------------------------------------------------

def server_form(stdscr, curses, t, has_color, f, text: str, start=None) -> str:
    """The form of one sshd file. *start* (v0.59.0, B-124 lot 4): a directive
    key to open the cursor on — the pont from an audit finding."""
    from bob import config_files as C
    from bob import ssh_assist as A
    from bob.tui import _chrome, _help
    from bob.tui import fixlog as _fl
    from bob.tui import ssh_knowledge as SK
    main = C.main_path("ssh")
    applied, defaults, notes = _measured("sshd", str(main) if main else None)
    # v0.50.0 — the audit's findings now, measured once with the rest: the
    # applied values in the colour of its verdict on them.
    found = C.findings("ssh", t)
    answers: dict = {}
    cursor_i, scroll, status = 0, 0, ""
    if start is not None:
        _picks0 = server_rows(t, text, answers, applied, defaults, found)[1]
        cursor_i = next((i for i, d in enumerate(_picks0) if d.key == start), 0)
    head = [("  " + t("ssh_assist_ui.server_intro"), "info"), ("", "body")] + _unmeasured_head(t, notes)
    while True:
        rows, picks = server_rows(t, text, answers, applied, defaults, found)
        h, w = stdscr.getmaxyx()
        body, selectable = _laid(head + rows, w, lambda x, k: k == "body" and bool(x.strip()))
        body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, _FORM_KEYS, w))
        cursor = selectable[cursor_i]
        at = cursor
        # The cursor's whole row on the screen (a wrapped field, and after
        # the last field the lines that close the form).
        end = selectable[cursor_i + 1] - 1 if cursor_i + 1 < len(selectable) else len(body) - 1
        scroll = 0 if cursor_i == 0 else min(scroll, at)
        scroll = max(scroll, end - body_h + 1)
        _fl._draw(stdscr, curses, t, _title(t, str(f.path)), body, _FORM_KEYS, has_color, scroll, at, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _FORM_KEYS)
        if _help.handled(act, stdscr, curses, t, has_color, "ssh_assist_form"):
            continue
        d = picks[cursor_i]
        if act == _keys.BACK:
            if not answers or _chrome.ask_confirm(stdscr, curses, t, t("ssh_assist_ui.drop_ask",
                                                                       count=len(answers))):
                return ""
        elif act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor_i = selectable.index(_fl._move(curses, act, ch, cursor, selectable, body_h))
        elif act == _keys.SELECT:
            cur = answers.get(d.key, A.current(text, d).values) or []
            try:
                got = _ask_value(stdscr, curses, t, has_color, _title(t, str(f.path), d.name), d, cur)
            except ValueError as exc:
                status = _chrome.refused(str(exc))
                continue
            if got is not None:
                answers[d.key] = got
        elif act == _keys.FIELD_REMOVE:
            if A.current(text, d).values or d.key in answers:
                answers[d.key] = None
            else:
                status = _chrome.info(t("ssh_assist_ui.nothing_to_remove", name=d.name))
        elif act == _keys.KNOWLEDGE:
            status = SK.show(stdscr, curses, t, has_color, "sshd", d.name)
        elif act == _keys.FORM_WRITE:
            if not answers:
                status = _chrome.info(t("ssh_assist_ui.nothing_changed"))
                continue
            status = _server_write(stdscr, curses, t, has_color, f, text, answers, applied, defaults, notes)
            if status is None:
                status = ""
                continue
            return status


def _server_write(stdscr, curses, t, has_color, f, text, answers, applied, defaults, notes):
    from bob import config_files as C
    from bob import ssh_assist as A
    from bob import ssh_keys
    from bob import ssh_knowledge as K
    from bob.tui import ssh_knowledge as SK
    wanted = {K.lookup("sshd", k).name: v for k, v in answers.items()}
    new = A.generate_server(text, wanted)
    files = C.files("ssh")
    keys = list(wanted)
    eff = A.effective("sshd", files, SK._texts(t), str(f.path), new, keys, defaults or {})
    lock = {"passwordauthentication", "kbdinteractiveauthentication", "pubkeyauthentication",
            "allowusers", "allowgroups", "denyusers", "denygroups", "permitrootlogin", "port",
            "listenaddress"}
    before = {k: (applied or {}).get(k) or (defaults or {}).get(k) for k in lock}
    after = dict(before)
    for k in lock:
        d = K.lookup("sshd", k)
        if d.name in wanted:
            got, where = eff.get(k, (None, "unknown"))
            after[k] = got if where != "unknown" else None
    changed = {K.lookup("sshd", k).key for k in answers}
    counts = None
    if changed & {"passwordauthentication", "kbdinteractiveauthentication", "pubkeyauthentication"}:
        try:
            counts = ssh_keys.allowed_counts()
        except Exception:      # noqa: BLE001 — the count unread is said, never fatal
            counts = None
    caller, groups = _caller()
    own = counts.get(caller) if counts is not None else None
    others = {a: n for a, n in counts.items() if a != caller} if counts is not None else None
    risks = A.risks(before, after, changed, caller, groups, own, others)
    return _review_and_write(stdscr, curses, t, has_color, f, "sshd", text, new, wanted, eff, risks, notes)


# --------------------------------------------------------------------------
# The client: Host blocks, then one block's form
# --------------------------------------------------------------------------

def blocks_rows(t, text: str):
    from bob import ssh_assist as A
    from bob import ssh_knowledge as K
    rows = [("  " + t("ssh_assist_ui.blocks_head"), "title")]
    found = A.blocks(text)
    for n, b in enumerate(found, 1):
        hn = b.values(K.lookup("ssh", "HostName"))
        user = b.values(K.lookup("ssh", "User"))
        extra = " · ".join(x for x in (_shown(hn) if hn else "", (t("ssh_assist_ui.user") + " " + user[0])
                                                                   if user else "") if x)
        rows.append((f"  {n:>2}  Host {b.patterns}" + (f"   {extra}" if extra else ""), "body"))
    if not found:
        rows.append(("  " + t("ssh_assist_ui.no_block"), "info"))
    return rows, found


def client_blocks(stdscr, curses, t, has_color, f, text: str) -> str:
    """The Host blocks of one ssh file: Enter opens one, n makes one."""
    from bob.tui import _chrome, _help
    from bob.tui import fixlog as _fl
    cursor_i, status = 0, ""
    head = [("  " + t("ssh_assist_ui.client_intro"), "info"), ("", "body")]
    while True:
        rows, found = blocks_rows(t, text)
        body, selectable = _laid(head + rows, stdscr.getmaxyx()[1], _field_pick)
        at = selectable[cursor_i] if selectable else None
        _fl._draw(stdscr, curses, t, _title(t, str(f.path)), body, _BLOCKS_KEYS, has_color, 0, at, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _BLOCKS_KEYS)
        if _help.handled(act, stdscr, curses, t, has_color, "ssh_assist_blocks"):
            continue
        if act == _keys.BACK:
            return ""
        if act in (_keys.MOVE, _keys.PAGE, _keys.EDGE) and selectable:
            h, w = stdscr.getmaxyx()
            body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, _BLOCKS_KEYS, w))
            cursor_i = selectable.index(_fl._move(curses, act, ch, selectable[cursor_i], selectable, body_h))
        elif act == _keys.SELECT and selectable:
            got = block_form(stdscr, curses, t, has_color, f, text, found[cursor_i])
            if got:
                return got
        elif act == _keys.NEW:
            got = block_form(stdscr, curses, t, has_color, f, text, None)
            if got:
                return got


def block_form(stdscr, curses, t, has_color, f, text: str, block) -> str:
    """One Host block's fields; row 1 its patterns."""
    from bob import manage_logs as ml
    from bob import ssh_assist as A
    from bob.tui import _chrome, _help
    from bob.tui import fixlog as _fl
    from bob.tui import ssh_knowledge as SK
    _applied, defaults, notes = _measured("ssh", None)
    patterns = block.patterns if block is not None else ""
    answers: dict = {}
    cursor_i, status = 0, ""
    fields = A.client_fields()
    if block is None:
        typed = ml._context_input(stdscr, t, None, t("ssh_assist_ui.patterns_prompt"), "")
        if not typed or not typed.strip():
            return ""
        patterns = typed.strip()
    while True:
        rows = _unmeasured_head(t, notes) + [("  " + t("ssh_assist_ui.block_head", patterns=patterns), "title"),
                (f"   1  Host {patterns}" + ("  → " + patterns if block is not None and patterns != block.patterns
                                              else ""), "body")]
        for n, d in enumerate(fields, 2):
            here = block.values(d) if block is not None else []
            # ssh -G's hostname is the destination it was given (BOB's probe
            # name, measured): never shown as a default.
            default = (t("ssh_assist_ui.default_destination") if d.key == "hostname"
                       else (defaults.get(d.key, []) if defaults is not None else None))
            rows.append(_field_row(t, n, d, here, None, default, answers.get(d.key, _UNSET), 0))
        body, selectable = _laid(_columns.laid(rows), stdscr.getmaxyx()[1], lambda x, k: k == "body")
        _fl._draw(stdscr, curses, t, _title(t, str(f.path), f"Host {patterns}"), body, _FORM_KEYS, has_color,
                  0, selectable[cursor_i], status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _FORM_KEYS)
        if _help.handled(act, stdscr, curses, t, has_color, "ssh_assist_form"):
            continue
        d = fields[cursor_i - 1] if cursor_i else None
        if act == _keys.BACK:
            if not answers and (block is None or patterns == block.patterns) or _chrome.ask_confirm(
                    stdscr, curses, t, t("ssh_assist_ui.drop_ask", count=max(1, len(answers)))):
                return ""
        elif act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor_i = selectable.index(_fl._move(curses, act, ch, selectable[cursor_i], selectable, len(body)))
        elif act == _keys.SELECT and d is None:
            typed = ml._context_input(stdscr, t, None, t("ssh_assist_ui.patterns_prompt"), patterns)
            if typed and typed.strip():
                if "#" in typed or any(c in typed for c in "\"'"):
                    status = _chrome.refused(t("ssh_assist_ui.bad.characters", name="Host", value=typed.strip()))
                else:
                    patterns = typed.strip()
        elif act == _keys.SELECT:
            cur = answers.get(d.key, block.values(d) if block is not None else []) or []
            try:
                got = _ask_value(stdscr, curses, t, has_color, _title(t, str(f.path), d.name), d, cur)
            except ValueError as exc:
                status = _chrome.refused(str(exc))
                continue
            if got is not None:
                answers[d.key] = got
        elif act == _keys.FIELD_REMOVE and d is not None:
            if (block is not None and block.values(d)) or d.key in answers:
                answers[d.key] = None
            else:
                status = _chrome.info(t("ssh_assist_ui.nothing_to_remove", name=d.name))
        elif act == _keys.KNOWLEDGE:
            status = SK.show(stdscr, curses, t, has_color, "ssh", d.name if d is not None else "Host")
        elif act == _keys.FORM_WRITE:
            if not answers and (block is not None and patterns == block.patterns):
                status = _chrome.info(t("ssh_assist_ui.nothing_changed"))
                continue
            from bob import ssh_knowledge as K
            wanted = {K.lookup("ssh", k).name: v for k, v in answers.items()}
            new = A.generate_client(text, block, patterns, wanted)
            got = _review_and_write(stdscr, curses, t, has_color, f, "ssh", text, new, wanted, {}, [], notes)
            if got is not None:
                return got


def assist(stdscr, curses, t, has_color, f, text: str, start=None) -> str:
    """``a`` in a file's view: the server's form, or the client's blocks.
    *start* (v0.59.0, B-124 lot 4): a directive key to open the cursor on — the
    pont from an audit finding; the client's blocks are not keyed by directive,
    so there it is ignored."""
    if f.kind == "sshd":
        return server_form(stdscr, curses, t, has_color, f, text, start=start)
    return client_blocks(stdscr, curses, t, has_color, f, text)
