"""v0.59.0 (B-126 lot 1) — the nftables rule screen of ``bob --manage-config``:
the closed catalogue's hardening rules (:mod:`bob.nftables_knowledge`), each
read from the script as the audit reads it, added to or reverted from
``/etc/nftables.conf`` (:mod:`bob.nftables_assist`).

Reached with ``a`` in the nftables file's view (``bob/tui/config.py``). The
write goes through ``config_files`` (root, the text checked by ``nft -c -f`` on
a copy first); the live apply — the firewall reloaded under ``arm_ruleset`` —
is a step of its own (lot 3), never run here, so the screen names it, it does
not do it.
"""

from __future__ import annotations

import re
import time

from bob.tui import _keys

_RULES_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.labelled(_keys.ASSIST, "rule"), _keys.HELP) + _keys.NESTED_EXIT
_PANEL_KEYS = _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT
_REVIEW_KEYS = (_keys.CONFIRM,) + _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT
_KEEP_KEYS = (_keys.CONFIRM, _keys.ROLLBACK_NOW) + _keys.NESTED_EXIT


def _title(t, *parts: str) -> str:
    from bob.tui.config import _title as config_title
    return config_title(t, t("config_files.tool.nftables"), *parts)


def _text_of(f) -> "str | None":
    from bob import config_files as C
    if f is None:
        return None
    if f.state == "absent":
        return ""
    try:
        return C.read_text(f)
    except C.ConfigError:
        return None


def _state_cell(t, st) -> "tuple[str, str | None]":
    """(the word for *st*, the colour of the word)."""
    from bob import nftables_knowledge as NK
    return {NK.PRESENT: (t("nft_kb_ui.state.present"), "good"),
            NK.ABSENT: (t("nft_kb_ui.state.absent"), None),
            NK.UNKNOWN: (t("nft_kb_ui.state.unknown"), "info")}[st]


def rule_rows(t, text: str) -> "tuple[list, list]":
    """One numbered row per catalogue rule, under its hook, with the state the
    file gives it (present/absent/unknown)."""
    from bob import _columns
    from bob import nftables_knowledge as NK
    from bob._columns import Cell, Row
    rows: list = []
    picks: list = []
    n = 0
    rules = NK.rules()
    for group in NK.GROUPS:
        rows.append(("  " + t(f"nft_kb_ui.group.{group}"), "title"))
        for r in rules:
            if r.hook != group:
                continue
            n += 1
            word, tone = _state_cell(t, NK.state(r, text))
            rows.append(Row(f"  {n:>2}  {t(r.text_key('what'))}", (Cell(t("nft_kb_ui.col_now"), word, tone),)))
            picks.append(r)
        rows.append(("", "body"))
    return _columns.laid(rows), picks


def rule_panel(t, r, text: str) -> "list[tuple[str, str]]":
    from bob import nftables_knowledge as NK
    st = NK.state(r, text)
    out: "list[tuple[str, str]]" = [("  " + t(r.text_key("what")), "title"), ("", "body"),
                                    ("  " + t("nft_kb_ui.head_doc"), "title"),
                                    ("  " + t("nft_kb_ui.label.why") + " " + t(r.text_key("why")), "body"),
                                    ("  " + t("nft_kb_ui.label.danger") + " " + t(r.text_key("danger")), "warn")]
    if r.lockout:
        out.append(("  " + t("nft_kb_ui.lockout"), "warn"))
    out += [("", "body"), ("  " + t("nft_kb_ui.head_measured"), "title")]
    word, tone = _state_cell(t, st)
    out.append(("  " + t("nft_kb_ui.now", state=word), tone or "body"))
    out.append(("  " + t(f"nft_kb_ui.hint.{st}"), "info"))
    return out


def rule_show(stdscr, curses, t, has_color, r, text: str) -> str:
    from bob.tui import fixlog as _fl
    _fl.read_panel(stdscr, curses, t, _title(t, t(r.text_key("what"))), rule_panel(t, r, text),
                   _PANEL_KEYS, has_color, topic="nftables_rule")
    return ""


def _ask_ports(stdscr, t) -> "list[int] | None":
    """The TCP ports a restrictive input policy must keep reachable (SSH).
    None when the operator backs out; an empty list when nothing valid was
    typed (``22`` is offered to begin with)."""
    from bob import manage_logs as ml
    typed = ml._context_input(stdscr, t, None, t("nft_kb_ui.ssh_ports_prompt"), "22")
    if typed is None:
        return None
    return [int(tok) for tok in re.split(r"[,\s]+", typed.strip()) if tok.isdigit() and 0 < int(tok) < 65536]


def rule_toggle(stdscr, curses, t, has_color, f, r) -> str:
    """*r* added to the file when absent, reverted when present; the review,
    then the write (checked by ``nft -c -f``). The live apply is not run here."""
    from bob import nftables_assist as A
    from bob import nftables_knowledge as NK
    from bob.tui import _chrome
    text = _text_of(f)
    if text is None:
        return _chrome.refused(t("nft_kb_ui.unreadable", path=str(f.path)))
    st = NK.state(r, text)
    if st == NK.UNKNOWN:
        return _chrome.info(t("nft_kb_ui.no_chain", hook=r.hook))
    add = st == NK.ABSENT
    ssh_ports = None
    if add and "ssh_ports" in r.needs:
        ssh_ports = _ask_ports(stdscr, t)
        if ssh_ports is None:
            return ""
        if not ssh_ports:
            return _chrome.info(t("nft_kb_ui.bad_ports"))
    try:
        new = A.generate(r, text, add=add, ssh_ports=ssh_ports)
    except A.UnsupportedEdit as exc:
        return _chrome.info(t(f"nft_kb_ui.{exc.key}", **exc.vars))
    if new == text:
        return _chrome.info(t("nft_kb_ui.nothing"))
    return _review_and_write(stdscr, curses, t, has_color, f, text, new) or ""


def _review_and_write(stdscr, curses, t, has_color, f, base: str, new: str) -> "str | None":
    """The diff; y writes (the text checked first), then offers the armed live
    apply (``nft -f`` under a ruleset rollback). None: back to the rule list."""
    from bob.tui import _help
    from bob.tui import fixlog as _fl
    from bob.tui.apt_assist import _write
    from bob.tui.bash_assist import _after_write
    from bob.tui.ssh_assist import diff_lines
    body = [("  " + t("ssh_assist_ui.review_head", path=str(f.path)), "title"), ("", "body")]
    body += diff_lines(base, new, str(f.path)) or [("    " + t("ssh_assist_ui.no_change"), "info")]
    body += [("", "body"), ("  " + t("nft_kb_ui.review_foot"), "info")]
    body = _fl._wrap(body, stdscr.getmaxyx()[1])
    while True:
        act = _fl._read(stdscr, curses, t, _title(t, t("ssh_assist_ui.review")), body, _REVIEW_KEYS, has_color,
                        topic="nftables_review")
        if act == _keys.BACK:
            return None
        if act == _keys.CONFIRM:
            out, said = _write(stdscr, t, f, base, new)
            status = _after_write(t, f, out, said)
            if out is None or out.kind != "written":
                return status
            return apply_live(stdscr, curses, t, has_color, f, status)
        _help.handled(act, stdscr, curses, t, has_color, "nftables_review")


def apply_live(stdscr, curses, t, has_color, f, done: str) -> str:
    """v0.59.0 (B-126 lot 3) — the written nftables script loaded into the
    running kernel (``nft -f``) under a ruleset rollback armed first, then the
    keep screen (y keeps / n reverts now / Esc leaves it armed). The file
    already holds at the next boot; this makes it live now. The sshd twin is
    ssh_assist.guarded_reload (lot 4 folds the keep screens into one)."""
    from bob import config_files as C
    from bob.tui import _chrome
    from bob.tui.config import _asker
    seconds = C.load_settings().rollback
    if not _chrome.ask_confirm(stdscr, curses, t, t("nft_apply_ui.apply_ask", path=str(f.path), seconds=seconds)):
        return _chrome.done(done + " " + t("nft_apply_ui.not_applied"))
    said: "list[str]" = []
    try:
        armed = C.apply_nftables_guarded(str(f.path), t, ask=_asker(stdscr, t), say=said.append)
    except C.ConfigError as exc:
        return _chrome.refused(done + " " + t(f"config_files.err.{exc.key}", **exc.vars))
    except OSError as exc:
        return _chrome.refused(done + " " + t("nft_apply_ui.apply_unknown", reason=str(exc)))
    if armed is None:
        return _chrome.refused(done + " " + (" ".join(s.strip() for s in said) or t("nft_apply_ui.not_applied")))
    return _keep_screen(stdscr, curses, t, has_color, f, armed)


def _keep_screen(stdscr, curses, t, has_color, f, armed: dict) -> str:
    """After the live load: y keeps it (asked from a new connection), n reverts
    the ruleset now; Esc leaves, and the rollback runs at its time. The shared
    timed-rollback panel (:mod:`bob.tui.rollback_panel`, lot 4)."""
    from bob.tui import rollback_panel as RP
    path = str(f.path)
    if armed.get("code") not in (0, None):
        lead = [("  " + t("nft_apply_ui.apply_failed", code=armed["code"], last=armed.get("last", "")), "alert")]
    else:
        lead = [("  " + t("nft_apply_ui.applied"), "ok")]
    deadline = time.strftime("%H:%M:%S", time.localtime(time.time() + armed["seconds"]))
    return RP.keep_panel(
        stdscr, curses, t, has_color, keep_keys=_KEEP_KEYS, title=_title(t, t("nft_apply_ui.title")),
        token=armed["token"], lead=lead,
        keep_ask=t("nft_apply_ui.keep_ask", seconds=armed["seconds"], deadline=deadline),
        armed_how=t(f"nft_apply_ui.armed_how.{armed['how']}"), topic="nftables_apply",
        kept=t("nft_apply_ui.kept", path=path), too_late=t("nft_apply_ui.too_late", path=path),
        now_texts={k: t(f"nft_apply_ui.now.{k}", path=path) for k in ("done", "skipped", "failed", "gone")},
        left_armed=t("nft_apply_ui.left_armed", deadline=deadline))


def rules_list(stdscr, curses, t, has_color, f, text: "str | None" = None) -> str:
    """``a`` in the nftables file's view: every catalogue rule, its state in the
    file; Enter its sheet, a adds it (absent) or reverts it (present)."""
    from bob.tui import _chrome
    from bob.tui import apt_knowledge as AK
    base = _text_of(f) if text is None else text
    if base is None:
        return _chrome.refused(t("nft_kb_ui.unreadable", path=str(f.path)))
    state = {"text": base}
    title = _title(t)

    def head():
        return [("  " + t("nft_kb_ui.intro"), "info"),
                ("  " + t("nft_kb_ui.armed_note"), "warn"), ("", "body")]

    def rows_of():
        return rule_rows(t, state["text"])

    def on_act(act, r):
        if r is None:
            return "", False
        if act == _keys.SELECT:
            return rule_show(stdscr, curses, t, has_color, r, state["text"]), False
        if act == _keys.ASSIST:
            got = rule_toggle(stdscr, curses, t, has_color, f, r)
            if got:
                state["text"] = _text_of(f) or state["text"]
            return got, bool(got)
        return "", False

    def wait(*_a):
        return None
    return AK._list_loop(stdscr, curses, t, has_color, title, head, rows_of, _RULES_KEYS, on_act,
                         topic="nftables_rules", wait=wait)
