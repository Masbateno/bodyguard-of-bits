"""v0.50.0 (B-079) — the assisted edits of Samba in bob --manage-config: the
parameters of [global] or of a share, a share created, a share removed —
all in smb.conf itself (decided with the user, 6 December 2026). The engine
is ``bob/samba_assist.py``.

Every change is shown before it is written: the difference, then what Samba
would apply differently — ``testparm`` run on a copy of the new text, as
the calling account (a share parameter added to [global] reaches only the
shares declared after it: the copy says which). Root writes it, testparm
having checked the text on a copy first. Then testparm reads the files
again: if it no longer loads them, the former text is back at once; its new
words are shown, the change kept only once confirmed. What Samba applies is
measured again, beside what was asked, and the reload of smbd proposed
(run only when confirmed).

The same check runs after any write of a Samba file from --manage-config (e,
a copy restored): bob/tui/config.py calls :func:`after_write`.
"""

from __future__ import annotations

from bob.tui import _keys

_FORM_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.FIELD_REMOVE, _keys.labelled(_keys.KNOWLEDGE, "setting"),
                                 _keys.FORM_WRITE, _keys.HELP) + _keys.NESTED_EXIT
_REVIEW_KEYS = (_keys.CONFIRM,) + _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT
_RESULT_KEYS = _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT
#: The changes listed in a review, at most.
_MAX_CHANGES = 40

_UNSET = object()


def _title(t, path: str, *more: str) -> str:
    from bob.tui.config import _title as config_title
    return config_title(t, path, t("samba_assist_ui.title"), *more)


def check_now():
    """testparm reading the files from smb.conf on (before and after a write)."""
    from bob import samba_knowledge as K
    from bob.tui import samba_knowledge as SK
    f = SK.main_file()
    if f is None:
        return K.Start("absent")
    return K.check(str(f.path))


def _main_text(t):
    """(smb.conf's File, its text, why not) — the file every edit here goes in."""
    from bob import config_files as C
    from bob.tui import _chrome
    from bob.tui import samba_knowledge as SK
    f = SK.main_file()
    if f is None:
        return None, None, _chrome.refused(t("samba_kb_ui.no_main", path="smb.conf", state="—"))
    if f.state != "readable":
        return None, None, _chrome.refused(t("config_ui.cannot_edit", path=str(f.path),
                                             state=t("config_files.state." + f.state)))
    try:
        return f, C.read_text(f), ""
    except C.ConfigError as exc:
        return None, None, _chrome.refused(t(f"config_files.err.{exc.key}", **exc.vars))


# --------------------------------------------------------------------------
# The parameters of a section (or of a share to create)
# --------------------------------------------------------------------------

def field_row(t, n: int, s, here, samba, pending, tone=None):
    """One field's row (bob/_columns.py). v0.50.0 — Samba's value in
    the colour of the audit's verdict on it (*tone*), the file's value too
    when it is the one Samba applies."""
    from bob import samba_knowledge as K
    from bob.tui import samba_knowledge as SK
    from bob._columns import Cell, Row
    tone = tone if samba is not None else None
    same = here is not None and samba is not None and K.same(s, here, samba)
    cells = (Cell(t("samba_assist_ui.here"), here if here is not None else "—", tone if same else None),
             Cell(t("samba_assist_ui.samba"), SK.shown(t, samba) if samba is not None else "—", tone))
    tail = "" if pending is _UNSET else "→ " + (t("samba_assist_ui.removed") if pending is None else pending)
    return Row(f"  {n:>2}  {s.name}", cells, tail)


def form_rows(t, main: str, text: str, section: str, answers: dict, m, new: bool,
              tones: "dict | None" = None) -> "tuple[list, list]":
    """(rows, the parameter behind each selectable row); *tones*: each
    parameter's verdict (bob/tui/samba_knowledge.verdicts), measured once."""
    from bob import samba_assist as A
    from bob import samba_knowledge as K
    from bob import _columns
    rows: list = []
    picks = []
    n = 0
    mine = [s for s in K.for_section(section) if s.editable]
    for group in K.GROUPS:
        here = [s for s in mine if s.group == group]
        if not here:
            continue
        rows.append(("  " + t(f"samba_kb_ui.group.{group}"), "title"))
        for s in here:
            n += 1
            cur = None if new else A.current(s, main, text, section)
            # A share to create: what [global] gives it (it is declared last).
            samba = (K.applied(s, m, "global") if new else K.applied(s, m, section)) if m.ok else None
            rows.append(field_row(t, n, s, cur, samba, answers.get(s.key, _UNSET), (tones or {}).get(s.key)))
            picks.append(s)
        rows.append(("", "body"))
    return _columns.laid(rows), picks


def _ask_value(stdscr, curses, t, has_color, title: str, s, section: str, current: str) -> "str | None":
    from bob import manage_logs as ml
    from bob import samba_assist as A
    if s.type in ("bool", "choice"):
        # v0.50.0 — a closed set chosen in a list (bob/tui/pick.py); a
        # boolean Samba reads (true, 1…) said as yes or no.
        from bob import samba_knowledge as K
        from bob.tui import pick
        if s.type == "bool":
            values, now = ("yes", "no"), {True: "yes", False: "no"}.get(K.as_bool(current), "")
        else:
            values, now = s.values, current
        got = pick.value(stdscr, curses, t, has_color, title, s.name, values, [now], topic="pick_value")
        if not got:
            return None
        why = A.check_value(s, got[0], section)
        if why:
            raise ValueError(t(f"samba_assist_ui.bad.{why}", name=s.name, value=got[0]))
        return A.written_value(s, got[0])
    hint = ", ".join(s.values) if s.values else t(f"samba_assist_ui.kind.{s.type}")
    typed = ml._context_input(stdscr, t, None, t("samba_assist_ui.value_prompt", name=s.name, hint=hint), current)
    if typed is None or not typed.strip():
        return None
    why = A.check_value(s, typed, section)
    if why:
        raise ValueError(t(f"samba_assist_ui.bad.{why}", name=s.name, value=typed.strip()))
    return A.written_value(s, typed)


def form(stdscr, curses, t, has_color, section: str, new_share: "str | None" = None,
         preset: "dict | None" = None) -> str:
    """a on a section's parameters: its form; w shows the change. With
    *new_share*, the form of a share to create (its path given)."""
    from bob import samba_assist as A
    from bob import samba_knowledge as K
    from bob.tui import _chrome, _help
    from bob.tui import fixlog as _fl
    from bob.tui import samba_knowledge as SK
    from bob.tui.ssh_assist import _laid
    f, text, why = _main_text(t)
    if f is None:
        return why
    main = str(f.path)
    label = f"[{new_share}]" if new_share else SK.section_label(t, section)
    title = _title(t, main, label)
    SK.measuring(stdscr, curses, t, has_color, title)
    m, reading = K.measure(main), K.read(main)
    if not new_share and section != "global" and section not in reading.declared:
        return _chrome.refused(t("samba_assist_ui.no_section", section=label, path=main))
    # v0.50.0 — the audit's verdicts, measured once with the rest (a share
    # not yet written has none).
    tones = SK.verdicts(t, [s for s in K.for_section(section) if s.editable], None if new_share else section)
    answers: dict = dict(preset or {})
    cursor_i, scroll, status = 0, 0, ""
    intro = "samba_assist_ui.intro_new" if new_share else "samba_assist_ui.intro"
    head = [("  " + t(intro, path=main, section=label), "info")] + SK.measure_lines(t, m, reading) + [("", "body")]
    while True:
        rows, picks = form_rows(t, main, text, section, answers, m, bool(new_share), tones)
        h, w = stdscr.getmaxyx()
        body, selectable = _laid(head + rows, w, lambda x, k: k == "body" and x[2:6].strip().isdigit())
        selectable = [i for i in selectable if i >= len(_fl._wrap(head, w))]
        body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, _FORM_KEYS, w))
        at = selectable[cursor_i]
        end = selectable[cursor_i + 1] - 1 if cursor_i + 1 < len(selectable) else len(body) - 1
        scroll = 0 if cursor_i == 0 else min(scroll, at)
        scroll = max(scroll, end - body_h + 1)
        _fl._draw(stdscr, curses, t, title, body, _FORM_KEYS, has_color, scroll, at, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _FORM_KEYS)
        if _help.handled(act, stdscr, curses, t, has_color, "samba_assist_form"):
            continue
        s = picks[cursor_i]
        if act == _keys.BACK:
            if not answers or _chrome.ask_confirm(stdscr, curses, t, t("ssh_assist_ui.drop_ask", count=len(answers))):
                return ""
        elif act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor_i = selectable.index(_fl._move(curses, act, ch, at, selectable, body_h))
        elif act == _keys.SELECT:
            cur = answers.get(s.key) or ("" if new_share else A.current(s, main, text, section)) or ""
            try:
                got = _ask_value(stdscr, curses, t, has_color, title, s, section, cur)
            except ValueError as exc:
                status = _chrome.refused(str(exc))
                continue
            if got is not None:
                answers[s.key] = got
        elif act == _keys.FIELD_REMOVE:
            if new_share and s.key in answers:
                del answers[s.key]
            elif not new_share and (A.current(s, main, text, section) is not None or s.key in answers):
                answers[s.key] = None
            else:
                status = _chrome.info(t("samba_assist_ui.nothing_to_remove", name=s.name))
        elif act == _keys.KNOWLEDGE:
            status = SK.show(stdscr, curses, t, has_color, s, "global" if new_share else section, m=m,
                             reading=reading)
        elif act == _keys.FORM_WRITE:
            if new_share:
                if not answers.get("path"):
                    status = _chrome.refused(t("samba_assist_ui.path_needed"))
                    continue
                new = A.add_share(text, new_share, {k: v for k, v in answers.items() if v is not None})
                extra = path_review(t, answers["path"])
                target = K.section_name(new_share)
            elif not answers:
                status = _chrome.info(t("ssh_assist_ui.nothing_changed"))
                continue
            else:
                new = A.generate(main, text, section, answers)
                extra, target = [], section
            got = propose(stdscr, curses, t, has_color, f, text, new, m, extra,
                          lambda target=target: again_rows(t, main, target, dict(answers)))
            if got is not None:
                return got


def path_review(t, path: str) -> "list[tuple[str, str]]":
    """The folder a new share serves, as the calling account sees it."""
    import os
    from bob.tui import samba_knowledge as SK
    if path.startswith("%"):
        return [("  " + t("samba_assist_ui.path_per_client", path=path), "info")]
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return [("  " + t("samba_assist_ui.path_absent", path=path), "warn")]
    except OSError:
        return [("  " + t("samba_assist_ui.path_unseen", path=path, account=SK._account()), "info")]
    import stat
    if not stat.S_ISDIR(st.st_mode):
        return [("  " + t("samba_assist_ui.path_not_dir", path=path), "warn")]
    return []


def again_rows(t, main: str, section: str, answers: dict) -> "list[tuple[str, str]]":
    """What Samba applies now, beside what was asked."""
    from bob import samba_knowledge as K
    from bob.tui import samba_knowledge as SK
    m, reading = K.measure(main), K.read(main)
    body = [("  " + t("samba_assist_ui.measured_again"), "title")] + SK.measure_lines(t, m, reading)
    if not m.ok:
        return body
    for key, value in answers.items():
        s = K.lookup(key)
        got = K.applied(s, m, section)
        body.append(("  " + t("samba_assist_ui.now_row", name=s.name,
                              wanted=t("samba_assist_ui.removed") if value is None else value,
                              value=SK.shown(t, got)), "body"))
        if value is not None and not K.same(s, value, got):
            evs = K.events(s, reading, section)
            where = f"{evs[-1].path}:{evs[-1].number}" if evs else "—"
            body.append(("      " + t("samba_assist_ui.not_applied", where=where), "warn"))
    return body


# --------------------------------------------------------------------------
# A share created, a share removed
# --------------------------------------------------------------------------

def share_new(stdscr, curses, t, has_color) -> str:
    """n on the shares: its name, its folder, then its form."""
    from bob import manage_logs as ml
    from bob import samba_assist as A
    from bob import samba_knowledge as K
    from bob.tui import _chrome
    f, text, why = _main_text(t)
    if f is None:
        return why
    reading = K.read(str(f.path))
    m = K.measure(str(f.path))
    existing = list(reading.shown.values()) + (K.shares(m) if m.ok else [])
    name = ml._context_input(stdscr, t, None, t("samba_assist_ui.share_name_prompt"))
    if not name or not name.strip():
        return ""
    bad = A.check_share_name(name, existing)
    if bad:
        return _chrome.refused(t(f"samba_assist_ui.bad.{bad}", name="[ ]", value=name.strip()))
    path = ml._context_input(stdscr, t, None, t("samba_assist_ui.share_path_prompt"))
    if not path or not path.strip():
        return ""
    bad = A.check_value(K.lookup("path"), path, K.section_name(name))
    if bad:
        return _chrome.refused(t(f"samba_assist_ui.bad.{bad}", name="path", value=path.strip()))
    name = " ".join(name.split())
    return form(stdscr, curses, t, has_color, K.section_name(name), new_share=name,
                preset={"path": path.strip(), "read_only": "yes"})


def share_remove(stdscr, curses, t, has_color, section: str) -> str:
    """d on a share: every block of it taken out of smb.conf, after the
    review. A share with lines in an included file is not removed here."""
    from bob import samba_assist as A
    from bob import samba_knowledge as K
    from bob.tui import _chrome
    f, text, why = _main_text(t)
    if f is None:
        return why
    main = str(f.path)
    elsewhere = A.share_elsewhere(main, text, section)
    if elsewhere:
        return _chrome.refused(t("samba_assist_ui.share_elsewhere", section=section, where=", ".join(elsewhere)))
    try:
        new = A.remove_share(text, section)
    except ValueError:
        return _chrome.refused(t("samba_assist_ui.no_section", section=f"[{section}]", path=main))
    return propose(stdscr, curses, t, has_color, f, text, new, K.measure(main), [], lambda: []) or ""


def for_line(stdscr, curses, t, has_color, f, text: str) -> str:
    """a in a Samba file's view: the number of a line, then the form of its
    section (written in smb.conf)."""
    from bob.tui import _chrome
    from bob.tui import samba_knowledge as SK
    # v0.50.0 (asked by the user, 11 December 2026) — the line chosen among
    # those that say something, never its number typed (bob/tui/pick.py).
    # Esc on the section's form comes back to the list, read again (pick.browse).
    from bob import config_files as C
    from bob.tui import pick

    def opened(number: int, text: str) -> str:
        found = SK.line_at(f, text, number)
        if found is None:
            return _chrome.refused(t("samba_kb_ui.line_unknown", number=number))
        return form(stdscr, curses, t, has_color, found[0])
    from bob.tui.config import line_tones
    return pick.browse(stdscr, curses, t, has_color, _title(t, str(f.path)),
                       lambda: C.read_text(next((g for g in C.files(f.tool) if g.path == f.path), f)), opened,
                       comments="#;", tones=line_tones(t, f))


# --------------------------------------------------------------------------
# The review, the write, testparm asked again
# --------------------------------------------------------------------------

def change_lines(t, before, after) -> "list[tuple[str, str]]":
    """What Samba would apply differently, read by testparm on the copy."""
    from bob import samba_knowledge as K
    out = [("  " + t("samba_assist_ui.changes_head"), "title")]
    if not after.ok:
        out.append(("  " + t("samba_assist_ui.copy_refused", said="; ".join(after.said) or "?"), "alert"))
        return out
    if not before.ok:
        out.append(("  " + t("samba_assist_ui.before_unknown"), "info"))
        return out
    rows = []
    for sec, name, a, b in K.changes(before, after):
        label = "[global]" if sec == "global" else f"[{sec}]"
        if b is None:
            rows.append(("    " + t("samba_assist_ui.share_gone", section=label), "warn"))
        elif a is None:
            rows.append(("    " + t("samba_assist_ui.share_new", section=label), "body"))
        else:
            rows.append((f"    {label} {name}: {a or '∅'} → {b or '∅'}", "body"))
    if not rows:
        rows.append(("    " + t("samba_assist_ui.no_applied_change"), "warn"))
    if len(rows) > _MAX_CHANGES:
        rows = rows[:_MAX_CHANGES] + [("    " + t("samba_assist_ui.more_changes", count=len(rows) - _MAX_CHANGES),
                                       "info")]
    out += rows
    fresh = [w for w in after.said if w not in set(before.said)]
    if fresh:
        out += [("", "body"), ("  " + t("samba_assist_ui.copy_words"), "warn")]
        out += [("      " + w, "verbatim") for w in fresh[-8:]]
    return out


def review_lines(t, f, old: str, new: str, before, extra) -> "list[tuple[str, str]]":
    from bob import samba_knowledge as K
    from bob.tui.ssh_assist import diff_lines
    body = [("  " + t("ssh_assist_ui.review_head", path=str(f.path)), "title"), ("", "body")]
    body += diff_lines(old, new, str(f.path)) or [("    " + t("ssh_assist_ui.no_change"), "info")]
    if new != old:
        body += [("", "body")] + change_lines(t, before, K.predict(str(f.path), new))
    if extra:
        body += [("", "body")] + list(extra)
    body += [("", "body"), ("  " + t("samba_assist_ui.review_foot"), "info")]
    return body


def propose(stdscr, curses, t, has_color, f, base: str, new: str, before_m, extra, again) -> "str | None":
    """The review; y writes, then testparm reads the files again. None: back
    to the form."""
    from bob.tui import _help
    from bob.tui import fixlog as _fl
    from bob.tui import samba_knowledge as SK
    from bob.tui.apt_assist import _write
    from bob.tui.bash_assist import _after_write
    keys = _RESULT_KEYS if new == base else _REVIEW_KEYS
    title = _title(t, str(f.path), t("ssh_assist_ui.review"))
    SK.measuring(stdscr, curses, t, has_color, title)
    body = _fl._wrap(review_lines(t, f, base, new, before_m, extra), stdscr.getmaxyx()[1])
    while True:
        act = _fl._read(stdscr, curses, t, title, body, keys, has_color, topic="samba_assist_review")
        if act == _keys.BACK:
            return None
        if act == _keys.CONFIRM:
            before = check_now()
            out, said = _write(stdscr, t, f, base, new)
            status = _after_write(t, f, out, said)
            if out is None or out.kind != "written":
                return status
            return after_write(stdscr, curses, t, has_color, f, before, status, again)
        _help.handled(act, stdscr, curses, t, has_color, "samba_assist_review")


def give_back(t, f) -> "tuple[str, str]":
    from bob import config_files as C
    try:
        return C.give_back_written("samba", str(f.path)), ""
    except C.ConfigError as exc:
        return "failed", t(f"config_files.err.{exc.key}", **exc.vars)
    except (OSError, ValueError) as exc:
        return "failed", str(exc)


def after_write(stdscr, curses, t, has_color, f, before, done: str, again=None) -> str:
    """Right after a Samba file was written: testparm reads the files again.
    If it loaded them before and no longer does, the former text is back at
    once; its new words are shown, the change kept only once confirmed. Then
    what Samba applies, measured again (*again()*: its rows), and the reload
    proposed."""
    from bob import samba_knowledge as K
    from bob.tui import _chrome
    from bob.tui import fixlog as _fl
    from bob.tui import samba_knowledge as SK
    from bob.tui.config import propose_reload
    title = _title(t, str(f.path), t("samba_assist_ui.result"))
    SK.measuring(stdscr, curses, t, has_color, title)
    after = check_now()
    if K.broken(before, after):
        got, said = give_back(t, f)
        why = t("samba_assist_ui.timeout", seconds=K.TIMEOUT) if after.state == "timeout" \
            else t("samba_assist_ui.exit", code=after.code if after.code is not None else "?")
        body = [("  " + t("samba_assist_ui.broken", path=str(f.path), why=why), "alert"), ("", "body")]
        body += [("      " + ln, "verbatim") for ln in after.said[-8:]]
        body += [("", "body"), ("  " + t(f"bash_assist_ui.given_back.{got}", path=str(f.path), said=said),
                                "ok" if got == "done" else "alert")]
        _fl._read(stdscr, curses, t, title, _fl._wrap(body, stdscr.getmaxyx()[1]), _RESULT_KEYS, has_color,
                  topic="samba_assist_result")
        text = t(f"bash_assist_ui.given_back.{got}", path=str(f.path), said=said)
        return _chrome.done(text) if got == "done" else _chrome.refused(text)
    fresh = K.new_words(before, after)
    if fresh:
        from bob.tui.config import _title as config_title
        body = [("  " + t("samba_assist_ui.new_words", path=str(f.path)), "warn"), ("", "body")]
        body += [("      " + ln, "verbatim") for ln in fresh[-8:]]
        _fl._draw(stdscr, curses, t, config_title(t, str(f.path)), _fl._wrap(body, stdscr.getmaxyx()[1]),
                  _chrome.CONFIRM_ACTIONS, has_color, 0, None, "")
        if not _chrome.ask_confirm(stdscr, curses, t, t("bash_assist_ui.keep_ask")):
            got, said = give_back(t, f)
            text = t(f"bash_assist_ui.given_back.{got}", path=str(f.path), said=said)
            return _chrome.done(text) if got == "done" else _chrome.refused(text)
    if after.state == "ok":
        done = done + " " + t("samba_assist_ui.loaded_again")
    else:
        # Not loaded before either (an include this account cannot read,
        # testparm absent): the check did not run — said, never implied.
        done = done + " " + t("samba_assist_ui.not_checked", account=SK._account())
    rows = again() if again is not None else []
    if rows:
        body = [("  " + t("samba_assist_ui.loaded_again_long"), "ok"), ("", "body")] + rows
        _fl._read(stdscr, curses, t, title, _fl._wrap(body, stdscr.getmaxyx()[1]), _RESULT_KEYS, has_color,
                  topic="samba_assist_result")
    return propose_reload(stdscr, curses, t, f, done)
