"""v0.48.0 (B-070) — the knowledge base's screens: a directive's panel (the
documentation, then what is measured here, never mixed), and its index
(entry 5 of the ssh menu). In a file's view, i opens the panel of one line
(bob/tui/config.py). What each line rests on is in bob/ssh_knowledge.py.

Like every module under bob/tui, this one never imports curses at top level.
"""

from __future__ import annotations

from bob import _names
from bob.tui import _keys

_PANEL_KEYS = _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT
_INDEX_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.HELP) + _keys.NESTED_EXIT
_MANUAL = {"sshd": "sshd_config(5)", "ssh": "ssh_config(5)"}


def _title(t, *parts: str) -> str:
    from bob.tui.ssh_keys import _title as ssh_title
    return ssh_title(t, t("ssh_kb_ui.title"), *parts)


def _where(path: str, number: int) -> str:
    return f"{path}:{number}"


def _values(values: "list[str]", t=None, d=None) -> str:
    """Values as measured; an old name the tool still prints said as such
    (OpenSSH 9.6 prints without-password for prohibit-password)."""
    syn = dict(d.value_synonyms) if d is not None and t is not None else {}
    return " · ".join(t("ssh_kb_ui.synonym", old=v, new=syn[v.lower()]) if v.lower() in syn else v
                      for v in values) if values else ""


def _measure_text(t, m) -> "tuple[str, str]":
    """(text, kind) of a value BOB did not measure: why, in the tool's words."""
    if m.reason == "privsep":
        return t("ssh_kb_ui.not_measured.privsep", said=m.said), "warn"
    if m.reason in ("no_binary", "no_keygen", "throwaway"):
        return t(f"ssh_kb_ui.not_measured.{m.reason}"), "info"
    return t("ssh_kb_ui.not_measured.failed", said=m.said or "?"), "warn"


def _said_text(t, side: str, s) -> "tuple[str, str]":
    """What one line does, by the reading rules."""
    if s.state == "wins":
        return t(f"ssh_kb_ui.state.wins.{side}"), "body"
    if s.state == "overridden":
        return t("ssh_kb_ui.state.overridden", where=_where(s.by.path, s.by.number)), "warn"
    if s.state == "adds":
        return t("ssh_kb_ui.state.adds"), "body"
    if s.state == "match_all":
        return t("ssh_kb_ui.state.match_all"), "body"
    if s.state == "listed":
        return t("ssh_kb_ui.state.listed"), "info"
    if s.state == "in_block":
        return t("ssh_kb_ui.state.in_block", block=s.line.block), "body"
    return t("ssh_kb_ui.state.structure"), "body"


def panel_lines(t, f, findings: "list" = ()) -> "list[tuple[str, str]]":
    """A directive's panel: the documentation (OpenSSH's manual pages), then
    what is measured on this host at the moment, then what is not."""
    from bob import ssh_knowledge as K
    out: "list[tuple[str, str]]" = []
    d = f.directive
    side_name = t(f"ssh_kb_ui.side.{f.side}")
    out.append((f"  {f.name} — {side_name}", "title"))
    out.append(("", "body"))
    out.append(("  " + t("ssh_kb_ui.head_doc", manual=_MANUAL[f.side]), "title"))
    if d is None:
        out.append(("  " + t("ssh_kb_ui.not_in_base", manual=_MANUAL[f.side].split("(")[0]), "info"))
    else:
        for part, kind in (("what", "body"), ("why", "body"), ("danger", "warn")):
            out.append((f"  {t('ssh_kb_ui.label.' + part)} {t(d.text_key(part))}", kind))
        if d.values:
            out.append((f"  {t('ssh_kb_ui.label.values')} {', '.join(d.values)}", "body"))
        out.append((f"  {t('ssh_kb_ui.label.many')} {t('ssh_kb_ui.many.' + d.many + '_' + f.side)}", "body"))
    out.append(("", "body"))
    out.append(("  " + t("ssh_kb_ui.head_measured"), "title"))
    binary = "sshd" if f.side == "sshd" else "ssh"
    # v0.50.0 (the user, 11 December 2026: "OpenSSH_9.6p1 … devrait être bleu
    # et sshd -V violet") — the version measured names the package: blue; the
    # command that measured it is violet when drawn (bob/_names.COMMANDS).
    out.append((f"  {t('ssh_kb_ui.label.version')} "
                + (f"{_names.tool(f.version)} ({binary} -V)" if f.version
                   else t("ssh_kb_ui.version_unknown", binary=binary)),
                "body" if f.version else "warn"))
    key = d.key if d else f.name.lower()
    dump = "sshd -T -f /dev/null" if f.side == "sshd" else "ssh -G -F /dev/null"
    if f.default.ok:
        got = f.default.values.get(key)
        text = (f"{_values(got, t, d)} ({dump})" if got else t("ssh_kb_ui.default_not_printed", command=dump))
        out.append((f"  {t('ssh_kb_ui.label.default')} {text}", "body"))
    else:
        text, kind = _measure_text(t, f.default)
        out.append((f"  {t('ssh_kb_ui.label.default')} {text}", kind))
        value, where = f.default_recorded
        if value is not None:
            out.append(("    " + t("ssh_kb_ui.default_recorded", value=_values([value], t, d),
                                    where=", ".join(where)), "info"))
    if d is not None:
        diff = K.varies(d)
        if diff:
            out.append(("  " + t("ssh_kb_ui.default_varies"), "info"))
            for value, where in diff:
                shown = value if value else t("ssh_kb_ui.not_printed")
                out.append((f"    {shown} — {', '.join(where)}", "info"))
    if f.side == "sshd":
        if f.applied is not None and f.applied.ok:
            got = f.applied.values.get(key)
            text = f"{_values(got, t, d)} (sshd -T)" if got else t("ssh_kb_ui.applied_not_printed")
            out.append((f"  {t('ssh_kb_ui.label.applied')} {text}", "body"))
        elif f.applied is not None:
            text, kind = _measure_text(t, f.applied)
            out.append((f"  {t('ssh_kb_ui.label.applied')} {text}", kind))
    else:
        out.append((f"  {t('ssh_kb_ui.label.applied')} {t('ssh_kb_ui.applied_client')}", "info"))
    out.append(("", "body"))
    out.append(("  " + t(f"ssh_kb_ui.head_lines.{f.side}"), "title"))
    if not f.said:
        out.append(("  " + t("ssh_kb_ui.no_line"), "info"))
    for s in f.said:
        mark = "▶" if f.line is not None and s.line.path == f.line.path and s.line.number == f.line.number else " "
        text, kind = _said_text(t, f.side, s)
        if s.line.block and s.state not in ("in_block", "match_all"):
            # A block runs to the next Host/Match whatever the indentation:
            # a line written flush left may still be in one (measured).
            text += " " + t("ssh_kb_ui.state.block_suffix", block=s.line.block)
        out.append((f"  {mark} {_where(s.line.path, s.line.number)}  {s.line.text.strip()}", "verbatim"))
        out.append((f"      {text}", kind))
    for path in f.unread:
        out.append(("  " + t("ssh_kb_ui.unread", path=path), "warn"))
    if f.side == "sshd" and f.applied is not None and f.applied.ok and f.said and not f.unread:
        wins = K.winner(f.said)
        got = f.applied.values.get(key)
        if wins and got and len(wins) == 1 and len(got) == 1 and K.same(d, wins[0], got[0]) is False:
            out.append(("  " + t("ssh_kb_ui.disagree", applied=got[0], lines=wins[0]), "alert"))
    if f.line is not None:
        out.append(("", "body"))
        here = _where(f.line.path, f.line.number)
        if f.line_said is None:
            out.append(("  " + t(f"ssh_kb_ui.line_not_read.{f.side}", where=here), "warn"))
        c = f.check
        tool = "sshd -t" if f.side == "sshd" else "ssh -G"
        if c is not None and c.state != "not_run":
            words = "; ".join(c.messages)
            kind = {"accepted": "body", "deprecated": "warn"}.get(c.state, "alert")
            out.append(("  " + t("ssh_kb_ui.check." + c.state, where=here, tool=tool, said=words), kind))
        elif c is not None:
            out.append(("  " + t("ssh_kb_ui.check.not_run", where=here, tool=tool), "info"))
    if d is not None and d.findings:
        from bob.cis_refs import host_cis
        mine = [h for h in findings if getattr(h, "key", "") in d.findings]
        out.append(("", "body"))
        out.append(("  " + t("ssh_kb_ui.head_bob"), "title"))
        if not mine:
            out.append(("  " + t("ssh_kb_ui.no_finding"), "info"))
        for h in mine:
            out.append((f"  [{h.level.value}] {h.message}", "warn"))
            out.append((f"      bob -e {h.key}", "verbatim"))
        for k in d.findings:
            # The host's own benchmark when one cites it (v0.42.0, B-043).
            ref, _code = host_cis(k)
            if ref:
                out.append(("  " + t("ssh_kb_ui.cis", finding=k, ref=ref), "info"))
    out.append(("", "body"))
    out.append(("  " + t(f"ssh_kb_ui.never_measured.{f.side}"), "info"))
    return out


def _texts(t):
    """The files' texts, as the files screen reads them (root's reading
    under sudo bob, the account's own files under its account)."""
    from bob import config_files as C

    def text_of(f):
        try:
            return C.read_text(f)
        except C.ConfigError:
            return None
    return text_of


def show(stdscr, curses, t, has_color, side: str, name: str, line=None) -> str:
    """The panel of *name* (opened on *line* when given), measured now."""
    from bob import config_files as C
    from bob import ssh_knowledge as K
    from bob.tui import fixlog as _fl
    files = C.files("ssh")
    read = K.reading(side, files, _texts(t))
    f = K.facts(side, name, read, line)
    findings = C.findings("ssh", t) if f.directive is not None and f.directive.findings else []
    body = panel_lines(t, f, findings)
    _fl.read_panel(stdscr, curses, t, _title(t, f.name), body, _PANEL_KEYS, has_color, topic="ssh_knowledge")
    return ""


def index_rows(t) -> "tuple[list[tuple[str, str]], list[tuple[str, str]]]":
    """(rows, the directive behind each selectable row): servers then clients."""
    from bob import ssh_knowledge as K
    rows: "list[tuple[str, str]]" = []
    picks: "list[tuple[str, str]]" = []
    n = 0
    for side in K.SIDES:
        ds = K.directives(side)
        rows.append(("  " + t(f"ssh_kb_ui.index_head.{side}", count=len(ds)), "title"))
        for d in ds:
            n += 1
            rows.append((f"  {n:>2}  {d.name}", "body"))
            picks.append((side, d.name))
        rows.append(("", "body"))
    return rows, picks


def index(stdscr, curses, t, has_color) -> str:
    """Every directive of the base; Enter opens its panel."""
    from bob.tui import _chrome, _help
    from bob.tui import fixlog as _fl
    rows, picks = index_rows(t)
    selectable = [i for i, (text, kind) in enumerate(rows) if kind == "body" and text.strip()]
    cursor, status, scroll = selectable[0], "", 0
    head = [("  " + t("ssh_kb_ui.index_intro"), "info"), ("", "body")]
    while True:
        h, w = stdscr.getmaxyx()
        body = head + rows
        body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, _INDEX_KEYS, w))
        at = len(head) + cursor
        # The cursor's row always on the screen.
        scroll = 0 if cursor == selectable[0] else min(scroll, at)
        scroll = max(scroll, at - body_h + 1)
        _fl._draw(stdscr, curses, t, _title(t), body, _INDEX_KEYS, has_color, scroll, at, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _INDEX_KEYS)
        if _help.handled(act, stdscr, curses, t, has_color, "ssh_knowledge_index"):
            continue
        if act == _keys.BACK:
            return ""
        if act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor = _fl._move(curses, act, ch, cursor, selectable, body_h)
        elif act == _keys.SELECT:
            side, name = picks[selectable.index(cursor)]
            status = show(stdscr, curses, t, has_color, side, name)
