"""v0.50.0 (B-078) — the assisted edits of APT in bob --manage-config: apt.conf's
settings (BOB's file /etc/apt/apt.conf.d/99bob), a source entry (in its own
file), the pins (BOB's file /etc/apt/preferences.d/00bob). The engine is
``bob/apt_assist.py``.

Every change is shown (the difference) before it is written; root writes
it, apt having checked the text on a copy first. Then, decided with the user
(6 December 2026): apt is asked at once to read its files again — its
configuration (``apt-config dump``), its sources (``apt-get indextargets``),
its preferences (``apt-cache policy``); what it read before the write and no
longer reads gives the former text back at once. What apt applies is then
measured again, beside what was asked.

The same check runs after any write of an apt file from --manage-config (e,
a copy restored): bob/tui/config.py calls :func:`after_write`.
"""

from __future__ import annotations

from bob.tui import _keys

_FORM_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.FIELD_REMOVE, _keys.labelled(_keys.KNOWLEDGE, "setting"),
                                 _keys.FORM_WRITE, _keys.HELP) + _keys.NESTED_EXIT
_ENTRY_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.FORM_WRITE, _keys.HELP) + _keys.NESTED_EXIT
_REVIEW_KEYS = (_keys.CONFIRM,) + _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT
_RESULT_KEYS = _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT

_UNSET = object()


def _title(t, path: str, *more: str) -> str:
    from bob.tui.config import _title as config_title
    return config_title(t, path, t("apt_assist_ui.title"), *more)


def bob_file(kind: str):
    """BOB's apt file of *kind* (apt_conf, apt_prefs), as config_files lists it."""
    from bob import config_files as C
    return next((f for f in C.files("sources") if f.role == "bob" and f.kind == kind), None)


def _text_of(t, f) -> "str | None":
    from bob import config_files as C
    if f.state == "absent":
        return ""
    try:
        return C.read_text(f)
    except C.ConfigError:
        return None


def _cannot(t, f) -> str:
    from bob.tui import _chrome
    return _chrome.refused(t("config_ui.cannot_edit", path=str(f.path), state=t("config_files.state." + f.state)))


# --------------------------------------------------------------------------
# apt.conf's settings, in BOB's file
# --------------------------------------------------------------------------

def field_row(t, n: int, s, here, m, pending, tone=None):
    """One field's row (bob/_columns.py). v0.50.0 — apt's value in the
    colour of the audit's verdict on it (*tone*), the file's value too when
    it is the one apt applies."""
    from bob import apt_knowledge as K
    from bob.tui import apt_knowledge as AK
    from bob._columns import Cell, Row
    value = K.applied(s, m) if m.ok else None
    tone = tone if value is not None else None
    same = here is not None and value is not None and here.strip().lower() == str(value).strip().lower()
    cells = (Cell(t("apt_assist_ui.here"), here if here is not None else "—", tone if same else None),
             Cell(t("apt_assist_ui.apt"), AK.shown(t, s, value) if m.ok else "—", tone))
    tail = "" if pending is _UNSET else "→ " + (t("apt_assist_ui.removed") if pending is None else pending)
    return Row(f"  {n:>2}  {s.name}", cells, tail)


def form_rows(t, text: str, answers: dict, m, tones: "dict | None" = None) -> "tuple[list[tuple[str, str]], list]":
    """(rows, the setting behind each selectable row); *tones*: each
    setting's verdict (bob/tui/apt_knowledge.verdicts), measured once."""
    from bob import apt_assist as A
    from bob import apt_knowledge as K
    from bob import _columns
    rows: list = []
    picks = []
    n = 0
    for group in K.GROUPS:
        mine = [s for s in K.settings() if s.group == group and s.editable]
        if not mine:
            continue
        rows.append(("  " + t(f"apt_kb_ui.group.{group}"), "title"))
        for s in mine:
            n += 1
            rows.append(field_row(t, n, s, A.current(s, text), m, answers.get(s.key, _UNSET),
                                  (tones or {}).get(s.key)))
            picks.append(s)
        rows.append(("", "body"))
    rows.append(("  " + t("apt_assist_ui.read_only"), "info"))
    return _columns.laid(rows), picks


def _ask_value(stdscr, curses, t, has_color, title: str, s, current: str) -> "str | None":
    from bob import apt_assist as A
    from bob import manage_logs as ml
    if s.type in ("bool", "choice"):
        # v0.50.0 — a closed set chosen in a list (bob/tui/pick.py); a
        # boolean apt reads (1, yes, on…) said as true or false.
        from bob import apt_knowledge as K
        from bob.tui import pick
        if s.type == "bool":
            values, now = ("true", "false"), {True: "true", False: "false"}.get(K.as_bool(current), "")
        else:
            values, now = s.values, current
        got = pick.value(stdscr, curses, t, has_color, title, s.name, values, [now], topic="pick_value")
        if not got:
            return None
        why = A.check_value(s, got[0])
        if why:
            raise ValueError(t(f"apt_assist_ui.bad.{why}", name=s.name, value=got[0]))
        return A.written_value(s, got[0])
    hint = ", ".join(s.values) if s.values else t(f"apt_assist_ui.kind.{s.type}")
    typed = ml._context_input(stdscr, t, None, t("apt_assist_ui.value_prompt", name=s.name, hint=hint), current)
    if typed is None or not typed.strip():
        return None
    why = A.check_value(s, typed)
    if why:
        raise ValueError(t(f"apt_assist_ui.bad.{why}", name=s.name, value=typed.strip()))
    return A.written_value(s, typed)


def settings_form(stdscr, curses, t, has_color) -> str:
    """a on the settings' screen (or in an apt.conf file's view): the form
    of BOB's file."""
    from bob import apt_assist as A
    from bob import apt_knowledge as K
    from bob.tui import _chrome, _help
    from bob.tui import apt_knowledge as AK
    from bob.tui import fixlog as _fl
    from bob.tui.ssh_assist import _laid
    f = bob_file("apt_conf")
    if f is None:
        return _chrome.refused(t("config_files.unavailable.no_apt"))
    text = _text_of(t, f)
    if text is None:
        return _cannot(t, f)
    title = _title(t, str(f.path))
    AK._measuring(stdscr, curses, t, has_color, title)
    m = K.measure()
    # v0.50.0 — the audit's verdicts, measured once with the rest.
    tones = AK.verdicts(t, [s for s in K.settings() if s.editable])
    answers: dict = {}
    cursor_i, scroll, status = 0, 0, ""
    head = [("  " + t("apt_assist_ui.intro", path=str(f.path)), "info")] + AK._measure_lines(t, m) + [("", "body")]
    while True:
        rows, picks = form_rows(t, text, answers, m, tones)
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
        if _help.handled(act, stdscr, curses, t, has_color, "apt_assist_form"):
            continue
        s = picks[cursor_i]
        if act == _keys.BACK:
            if not answers or _chrome.ask_confirm(stdscr, curses, t, t("ssh_assist_ui.drop_ask", count=len(answers))):
                return ""
        elif act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor_i = selectable.index(_fl._move(curses, act, ch, at, selectable, body_h))
        elif act == _keys.SELECT:
            cur = answers.get(s.key, A.current(s, text)) or ""
            try:
                got = _ask_value(stdscr, curses, t, has_color, _title(t, str(f.path), s.name), s, cur)
            except ValueError as exc:
                status = _chrome.refused(str(exc))
                continue
            if got is not None:
                answers[s.key] = got
        elif act == _keys.FIELD_REMOVE:
            if A.current(s, text) is not None or s.key in answers:
                answers[s.key] = None
            else:
                status = _chrome.info(t("apt_assist_ui.nothing_to_remove", name=s.name))
        elif act == _keys.KNOWLEDGE:
            status = AK.show(stdscr, curses, t, has_color, s, m=m)
        elif act == _keys.FORM_WRITE:
            if not answers:
                status = _chrome.info(t("ssh_assist_ui.nothing_changed"))
                continue
            new = A.generate(text, answers)
            extra = settings_review(t, f, answers)
            got = propose(stdscr, curses, t, has_color, f, text, new, extra,
                          lambda: settings_again(t, answers))
            if got is not None:
                return got


def settings_review(t, f, answers: dict) -> "list[tuple[str, str]]":
    """What apt keeps after BOB's file: a line read later sets it again."""
    from bob import apt_knowledge as K
    lines, _unread = K.file_lines(K._read_text)
    out = []
    for key in answers:
        s = K.lookup(key)
        for ln in K.later_than(str(f.path), s, lines):
            out.append(("  " + t("apt_assist_ui.set_after", name=s.name, where=f"{ln.path}:{ln.number}"), "warn"))
    return out


def settings_again(t, answers: dict) -> "list[tuple[str, str]]":
    from bob import apt_assist as A
    from bob import apt_knowledge as K
    from bob.tui import apt_knowledge as AK
    m = K.measure()
    body = [("  " + t("apt_assist_ui.measured_again"), "title")] + AK._measure_lines(t, m)
    if not m.ok:
        return body
    lines, _unread = K.file_lines(K._read_text)
    for key, value in answers.items():
        s = K.lookup(key)
        got = K.applied(s, m)
        body.append(("  " + t("apt_assist_ui.now_row", name=s.name,
                              wanted=t("apt_assist_ui.removed") if value is None else value,
                              value=AK.shown(t, s, got)), "body"))
        if value is not None and not K.same(s, A.written_value(s, value), got if isinstance(got, str) else None):
            where = AK._where(K.events(s, lines))
            body.append(("      " + t("apt_assist_ui.not_applied", where=where or "—"), "warn"))
    return body


# --------------------------------------------------------------------------
# A source entry
# --------------------------------------------------------------------------

def entry_form(stdscr, curses, t, has_color, e) -> str:
    """a on an entry: switched on or off, the options that switch the
    signature check off taken out, its key named; w shows the change."""
    from bob import apt_assist as A
    from bob import config_files as C
    from bob import manage_logs as ml
    from bob.tui import _chrome, _help
    from bob.tui import fixlog as _fl
    f = next((g for g in C.files("sources") if str(g.path) == e.path), None)
    if f is None:
        return _chrome.refused(t("config_files.err.not_listed", path=e.path, tool="sources"))
    text = _text_of(t, f)
    if text is None:
        return _cannot(t, f)
    # The entry as the text read now holds it: its lines are this text's.
    now = A.entry_in(text, e)
    if now is None:
        return _chrome.refused(t("ssh_assist_ui.changed_meanwhile", path=e.path))
    e = now
    enabled, drop, signed_by = e.enabled, [], A._KEEP
    status = ""
    cursor = 0
    title = _title(t, f"{e.path}:{e.index}")
    while True:
        fields = [("enabled", t("apt_assist_ui.entry.enabled", value=t("apt_assist_ui.yes" if enabled else
                                                                        "apt_assist_ui.no")))]
        for opt in e.unsafe():
            gone = opt in drop
            fields.append((opt, t("apt_assist_ui.entry.unsafe", option=f"{opt}={e.option(opt)}")
                           + ("  → " + t("apt_assist_ui.removed") if gone else "")))
        sb = e.option("signed-by") if signed_by is A._KEEP else signed_by
        fields.append(("signed-by", t("apt_assist_ui.entry.signed_by", value=sb or "—")))
        body = [("  " + t("apt_assist_ui.entry.intro"), "info"), ("", "body")]
        body += [(f"  {n:>2}  {label}", "body") for n, (_k, label) in enumerate(fields, 1)]
        _fl._draw(stdscr, curses, t, title, body, _ENTRY_KEYS, has_color, 0, 2 + cursor, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _ENTRY_KEYS)
        if _help.handled(act, stdscr, curses, t, has_color, "apt_entry_form"):
            continue
        if act == _keys.BACK:
            return ""
        if act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor = _fl._move(curses, act, ch, cursor, list(range(len(fields))), len(fields))
        elif act == _keys.SELECT:
            key = fields[cursor][0]
            if key == "enabled":
                enabled = not enabled
            elif key == "signed-by":
                # v0.50.0 (asked by the user, 11 December 2026) — the keyrings
                # of the folders sources.list(5) recommends, chosen; another
                # path typed as before.
                from bob.tui import pick
                rings, unread = A.keyrings()
                now = sb
                items = [f"{r}  {t('pick.current')}" if r == now else r for r in rings]
                tail = [("  " + t("apt_assist_ui.keyrings_unread", path=d), "info") for d in unread]
                if not rings:
                    tail.append(("  " + t("apt_assist_ui.keyrings_none", dirs=", ".join(A.KEYRING_DIRS)), "info"))
                got = pick.choose(stdscr, curses, t, has_color, title, t("apt_assist_ui.keyrings_head"), items,
                                  other=t("apt_assist_ui.keyring_other"),
                                  current=tuple(i for i, r in enumerate(rings) if r == now), tail=tail,
                                  topic="pick_keyring")
                if got is None:
                    continue
                typed = rings[got[0]] if got != pick.OTHER else \
                    ml._context_input(stdscr, t, None, t("apt_assist_ui.signed_by_prompt"), sb or "")
                if typed and typed.strip():
                    why = A.check_signed_by(typed)
                    if why:
                        status = _chrome.refused(t(f"apt_assist_ui.bad.{why}", name="signed-by", value=typed.strip()))
                    else:
                        signed_by = typed.strip()
            else:
                drop = [d for d in drop if d != key] if key in drop else drop + [key]
        elif act == _keys.FORM_WRITE:
            try:
                new = A.change_entry(text, e, enabled=None if enabled == e.enabled else enabled, drop=tuple(drop),
                                     signed_by=signed_by)
            except ValueError as exc:
                status = _chrome.refused(t(f"apt_assist_ui.bad.{exc}", name="signed-by", value=""))
                continue
            if new == text:
                status = _chrome.info(t("ssh_assist_ui.nothing_changed"))
                continue
            got = propose(stdscr, curses, t, has_color, f, text, new, [],
                          lambda wanted=enabled: entry_again(t, e, wanted))
            if got is not None:
                return got


def entry_again(t, e, enabled: bool) -> "list[tuple[str, str]]":
    from bob import apt_knowledge as K
    read, said = K.read_entries()
    body = [("  " + t("apt_assist_ui.measured_again"), "title")]
    if read is None:
        from bob.tui import apt_knowledge as AK
        return body + [AK._not_measured(t, "apt-get indextargets", "failed", said)]
    now = e.id in read
    body.append(("  " + t("apt_assist_ui.entry.read_now" if now else "apt_assist_ui.entry.not_read_now", id=e.id),
                 "body" if now == enabled else "warn"))
    return body


# --------------------------------------------------------------------------
# The pins, in BOB's file
# --------------------------------------------------------------------------

def _pin_file(t):
    from bob.tui import _chrome
    f = bob_file("apt_prefs")
    if f is None:
        return None, None, _chrome.refused(t("config_files.unavailable.no_apt"))
    text = _text_of(t, f)
    if text is None:
        return None, None, _cannot(t, f)
    return f, text, ""


def pin_add(stdscr, curses, t, has_color) -> str:
    from bob import apt_assist as A
    from bob import manage_logs as ml
    from bob.tui import _chrome
    f, text, why = _pin_file(t)
    if f is None:
        return why
    package = ml._context_input(stdscr, t, None, t("apt_assist_ui.pin.package_prompt"))
    if not package or not package.strip():
        return ""
    pin = ml._context_input(stdscr, t, None, t("apt_assist_ui.pin.pin_prompt"), "release a=")
    if not pin or not pin.strip():
        return ""
    priority = ml._context_input(stdscr, t, None, t("apt_assist_ui.pin.priority_prompt"))
    if not priority or not priority.strip():
        return ""
    bad = A.check_pin(package, pin, priority)
    if bad:
        return _chrome.refused(t(f"apt_assist_ui.bad.{bad}", name="Pin", value=priority.strip()))
    new = A.add_pin(text, package, pin, priority)
    return propose(stdscr, curses, t, has_color, f, text, new, pins_review(t, package),
                   lambda: pins_again(t, package, pin, priority)) or ""


def pin_change(stdscr, curses, t, has_color, p) -> str:
    from bob import apt_assist as A
    from bob import manage_logs as ml
    from bob.tui import _chrome
    f, text, why = _pin_file(t)
    if f is None:
        return why
    priority = ml._context_input(stdscr, t, None, t("apt_assist_ui.pin.priority_prompt"), p.priority)
    if not priority or not priority.strip():
        return ""
    bad = A.check_pin(p.package, p.pin, priority)
    if bad:
        return _chrome.refused(t(f"apt_assist_ui.bad.{bad}", name="Pin-Priority", value=priority.strip()))
    new = A.set_priority(text, p, priority)
    return propose(stdscr, curses, t, has_color, f, text, new, pins_review(t, p.package),
                   lambda: pins_again(t, p.package, p.pin, priority)) or ""


def pin_remove(stdscr, curses, t, has_color, p) -> str:
    from bob import apt_assist as A
    f, text, why = _pin_file(t)
    if f is None:
        return why
    return propose(stdscr, curses, t, has_color, f, text, A.remove_pin(text, p), [], lambda: []) or ""


def pins_review(t, package: str) -> "list[tuple[str, str]]":
    """The pins that beat the one asked. Measured (apt 2.8.4 and 3.0.4, 11
    and 12 December 2026): a pin that names packages wins over every
    ``Package: *`` pin, wherever either is read, and among those the first
    that matches a version wins; among ``Package: *`` pins the first that
    matches an index gives it its priority, and a version takes the highest
    of its indexes'. So: the pins
    read before BOB's file that hold the same packages, and, for a
    ``Package: *`` pin, every pin anywhere that names packages."""
    from pathlib import Path

    from bob import apt_knowledge as K
    ps, _unread = K.pins()
    bob = K.bob_prefs()
    out = []
    for p in ps:
        here = Path(p.path)
        # apt reads /etc/apt/preferences, then preferences.d by name: read
        # before BOB's file whether or not that file exists yet (before
        # 0.50.0's release, every pin was said read before while 00bob was
        # still to be made — found by the test of the external review's point).
        before = here != bob and (here.parent != bob.parent or here.name < bob.name)
        if before and set(p.package.split()) & set(package.split()):
            out.append(("  " + t("apt_assist_ui.pin.read_before", where=f"{p.path}:{p.number}", priority=p.priority),
                        "warn"))
        elif package.strip() == "*" and p.specific:
            out.append(("  " + t("apt_assist_ui.pin.named_wins", where=f"{p.path}:{p.number}", packages=p.package,
                                 priority=p.priority), "warn"))
    return out


def pins_again(t, package: str, pin: str, priority: str) -> "list[tuple[str, str]]":
    from bob import apt_knowledge as K
    from bob.tui import apt_knowledge as AK
    ps, _unread = K.pins()
    mine = next((p for p in ps if p.path == str(K.bob_prefs()) and p.package == package.strip()
                 and p.pin == pin.strip()), None)
    body = [("  " + t("apt_assist_ui.measured_again"), "title")]
    if mine is None:
        return body
    return body + [("  " + f"{mine.package} · {mine.pin} · {priority.strip()}", "body")] \
        + AK.pin_effect_lines(t, mine, K.policy())


# --------------------------------------------------------------------------
# The review, the write, apt asked again
# --------------------------------------------------------------------------

def review_lines(t, f, old: str, new: str, extra) -> "list[tuple[str, str]]":
    from bob.tui.ssh_assist import diff_lines
    body = [("  " + t("ssh_assist_ui.review_head", path=str(f.path)), "title"), ("", "body")]
    body += diff_lines(old, new, str(f.path)) or [("    " + t("ssh_assist_ui.no_change"), "info")]
    if extra:
        body += [("", "body")] + list(extra)
    body += [("", "body"), ("  " + t("apt_assist_ui.review_foot"), "info")]
    return body


def _write(stdscr, t, f, base: str, new: str):
    """*new* written by root on the text the form read (a file changed since
    is never overwritten)."""
    from bob import config_files as C
    from bob.tui import config as screen

    def editor(argv) -> int:
        with open(argv[-1], "rb") as fh:
            now = fh.read()
        if now != base.encode("utf-8"):
            return 1
        with open(argv[-1], "wb") as fh:
            fh.write(new.encode("utf-8"))
        return 0
    said: "list[str]" = []
    try:
        return C.edit(f, t, run_editor=editor, ask=screen._asker(stdscr, t), say=said.append), said
    except C.ConfigError as exc:
        return None, [t(f"config_files.err.{exc.key}", **exc.vars)]


def propose(stdscr, curses, t, has_color, f, base: str, new: str, extra, again) -> "str | None":
    """The review; y writes, then apt is asked to read its files again.
    None: back to the form."""
    from bob import apt_knowledge as K
    from bob.tui import _help
    from bob.tui import fixlog as _fl
    from bob.tui.bash_assist import _after_write
    keys = _RESULT_KEYS if new == base else _REVIEW_KEYS
    body = _fl._wrap(review_lines(t, f, base, new, extra), stdscr.getmaxyx()[1])
    while True:
        act = _fl._read(stdscr, curses, t, _title(t, str(f.path), t("ssh_assist_ui.review")), body, keys,
                        has_color, topic="apt_assist_review")
        if act == _keys.BACK:
            return None
        if act == _keys.CONFIRM:
            before = K.check_all()
            out, said = _write(stdscr, t, f, base, new)
            status = _after_write(t, f, out, said)
            if out is None or out.kind != "written":
                return status
            return after_write(stdscr, curses, t, has_color, f, base, new, before, status, again)
        _help.handled(act, stdscr, curses, t, has_color, "apt_assist_review")


def give_back(t, f) -> "tuple[str, str]":
    from bob import config_files as C
    try:
        return C.give_back_written("sources", str(f.path)), ""
    except C.ConfigError as exc:
        return "failed", t(f"config_files.err.{exc.key}", **exc.vars)
    except (OSError, ValueError) as exc:
        return "failed", str(exc)


def after_write(stdscr, curses, t, has_color, f, base: str, new: str, before: dict, done: str,
                again=None) -> str:
    """Right after an apt file was written: apt reads its files again. What
    it read before and no longer reads gives the former text back at once;
    new words from apt are shown, the change kept only once confirmed. Then
    what apt applies, measured again (*again()*: its rows)."""
    from bob import apt_knowledge as K
    from bob.tui import _chrome
    from bob.tui import apt_knowledge as AK
    from bob.tui import fixlog as _fl
    title = _title(t, str(f.path), t("apt_assist_ui.result"))
    AK._measuring(stdscr, curses, t, has_color, title)
    after = K.check_all()
    broken = K.broken(before, after)
    if broken:
        got, said = give_back(t, f)
        body = [("  " + t("apt_assist_ui.broken", path=str(f.path)), "alert"), ("", "body")]
        for c in broken:
            st = after[c]
            why = t("apt_assist_ui.timeout", seconds=K.TIMEOUT) if st.state == "timeout" \
                else t("apt_assist_ui.exit", code=st.code if st.code is not None else "?")
            body.append(("  " + t("apt_assist_ui.broken_check", check=t("apt_assist_ui.check." + c), why=why), "alert"))
            body += [("      " + ln, "verbatim") for ln in st.said[-8:]]
        body += [("", "body"), ("  " + t(f"bash_assist_ui.given_back.{got}", path=str(f.path), said=said),
                                "ok" if got == "done" else "alert")]
        _fl._read(stdscr, curses, t, title, _fl._wrap(body, stdscr.getmaxyx()[1]), _RESULT_KEYS, has_color,
                  topic="apt_assist_result")
        text = t(f"bash_assist_ui.given_back.{got}", path=str(f.path), said=said)
        return _chrome.done(text) if got == "done" else _chrome.refused(text)
    fresh = K.new_words(before, after)
    if fresh:
        body = [("  " + t("apt_assist_ui.new_words", path=str(f.path)), "warn"), ("", "body")]
        for c, lines in fresh.items():
            body.append(("  " + t("apt_assist_ui.check." + c) + ":", "body"))
            body += [("      " + ln, "verbatim") for ln in lines[-8:]]
        from bob.tui.config import _title as config_title
        _fl._draw(stdscr, curses, t, config_title(t, str(f.path)), _fl._wrap(body, stdscr.getmaxyx()[1]),
                  _chrome.CONFIRM_ACTIONS, has_color, 0, None, "")
        if not _chrome.ask_confirm(stdscr, curses, t, t("bash_assist_ui.keep_ask")):
            got, said = give_back(t, f)
            text = t(f"bash_assist_ui.given_back.{got}", path=str(f.path), said=said)
            return _chrome.done(text) if got == "done" else _chrome.refused(text)
    done = done + " " + t("apt_assist_ui.read_again")
    rows = again() if again is not None else []
    if not rows:
        return _chrome.done(done)
    body = [("  " + t("apt_assist_ui.read_again_long"), "ok"), ("", "body")] + rows
    _fl._read(stdscr, curses, t, title, _fl._wrap(body, stdscr.getmaxyx()[1]), _RESULT_KEYS, has_color,
              topic="apt_assist_result")
    return _chrome.done(done)
