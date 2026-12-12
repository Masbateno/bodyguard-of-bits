"""v0.51.0 — the kernels installed, in bob --manage-config's kernel menu
(bob/tui/kernel_config.py): newest first, the one running marked; Enter its
panel, d its removal (bob/kernels.py: never the one running, never before
the newest was booted; apt's removal simulated first).

Like every module under bob/tui, this one never imports curses at top level.
"""

from __future__ import annotations

from bob.tui import _keys

_LIST_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.labelled(_keys.DELETE, "kernel"), _keys.HELP) \
    + _keys.NESTED_EXIT
_PANEL_KEYS = _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT
_COMMAND_KEYS = _keys.NAVIGATION + (_keys.RUN, _keys.HELP) + _keys.NESTED_EXIT


def _title(t, *parts: str) -> str:
    from bob.tui.config import _title as config_title
    return config_title(t, t("config_files.tool.kernel"), t("kernel_ui.menu.kernels"), *parts)


def boot_space(t) -> str:
    import shutil
    try:
        u = shutil.disk_usage("/boot")
    except OSError:
        return ""
    return t("kernels_ui.boot_space", free=_mib(u.free), total=_mib(u.total))


def _mib(n: int) -> str:
    return f"{n / 1048576:.0f} MiB"


def rows(t, kernels, mgr: str) -> "tuple[list, list]":
    from bob import kernels as K
    from bob import _columns
    from bob._columns import Cell, Row
    out: list = []
    kinds: "list[str]" = []
    picks = []
    for n, k in enumerate(kernels, 1):
        marks = []
        if k.running:
            marks.append(t("kernels_ui.mark.running"))
        if k.newest:
            marks.append(t("kernels_ui.mark.newest"))
        if not k.image:
            marks.append(t("kernels_ui.mark.no_image"))
        why = K.refusal(k, kernels, mgr)
        kinds.append("ok" if k.running else "body")
        out.append(Row(f"  {n:>2}  {k.release}", (Cell("", " · ".join(marks) or "—"),
                                                  Cell(t("kernels_ui.col_package"), ", ".join(k.packages) or "—")),
                       t(f"kernels_ui.why.{why}") if why and not k.running else ""))
        picks.append(k)
    laid = iter(kinds)
    return [(text, next(laid)) if kind == "body" and text[2:6].strip().isdigit() else (text, kind)
            for text, kind in _columns.laid(out)], picks


def screen(stdscr, curses, t, has_color) -> str:
    """The kernels installed: Enter a panel, d a removal."""
    from bob import kernels as K
    from bob.tui import apt_knowledge as AK
    state: dict = {}

    def load():
        state["mgr"] = K.manager()
        state["kernels"] = K.installed(state["mgr"])

    load()

    def head():
        out = [("  " + t("kernels_ui.intro", running=K._running()), "info")]
        space = boot_space(t)
        if space:
            out.append(("  " + space, "info"))
        if not state["kernels"]:
            out.append(("  " + t("kernels_ui.none_found"), "warn"))
        return out + [("", "body")]

    def rows_of():
        return rows(t, state["kernels"], state["mgr"])

    def on_act(act, k):
        if k is None:
            return "", False
        if act == _keys.SELECT:
            return show(stdscr, curses, t, has_color, k, state["kernels"], state["mgr"]), False
        if act == _keys.DELETE:
            got = remove(stdscr, curses, t, has_color, k, state["kernels"], state["mgr"])
            load()
            return got, True
        return "", False

    def wait(*_a):
        return None
    return AK._list_loop(stdscr, curses, t, has_color, _title(t), head, rows_of, _LIST_KEYS, on_act,
                         topic="kernels", wait=wait)


def panel(t, k, kernels, mgr: str) -> "list[tuple[str, str]]":
    from bob import kernels as K
    out = [(f"  {k.release}", "title"), ("", "body")]
    if k.running:
        out.append(("  " + t("kernels_ui.running_long"), "ok"))
    if k.newest:
        out.append(("  " + t("kernels_ui.newest_long"), "body"))
    out.append(("  " + t("kernels_ui.image", path=k.image or "—"), "body"))
    out.append(("  " + t("kernels_ui.modules", path=k.modules or "—"), "body"))
    out.append(("  " + t("kernels_ui.packages", names=", ".join(k.packages) or "—", manager=mgr or "—"), "body"))
    why = K.refusal(k, kernels, mgr)
    out.append(("", "body"))
    if why:
        out.append(("  " + t(f"kernels_ui.refused.{why}"), "warn" if why != "running" else "info"))
    else:
        out.append(("  " + t("kernels_ui.removable", command=" ".join(K.command(k, mgr))), "body"))
        if K.last_fallback(k, kernels):
            out.append(("  " + t("kernels_ui.last_fallback"), "warn"))
    return out


def show(stdscr, curses, t, has_color, k, kernels, mgr: str) -> str:
    from bob.tui import fixlog as _fl
    _fl.read_panel(stdscr, curses, t, _title(t, k.release), panel(t, k, kernels, mgr), _PANEL_KEYS, has_color,
                   topic="kernel_panel")
    return ""


def remove(stdscr, curses, t, has_color, k, kernels, mgr: str) -> str:
    """*k*'s removal: refused with its reason, or shown (apt: the packages
    its simulation removes), confirmed, the perimeter asked, run through
    the person's sudo or doas, written to the journal; the effect read again."""
    import shlex
    from bob import kernels as K
    from bob.tui import _chrome, switch
    from bob.tui import fixlog as _fl
    from bob.tui.services import prefix
    why = K.refusal(k, kernels, mgr)
    if why:
        return _chrome.refused(t(f"kernels_ui.refused.{why}"))
    words = prefix()
    if words is None:
        return _chrome.refused(t("kernels_ui.no_privilege"))
    argv = K.command(k, mgr)
    w = stdscr.getmaxyx()[1]
    body = [("  " + t("kernels_ui.remove_head", release=k.release), "title"), ("", "body")]
    if mgr == "apt":
        ok, said = K.simulate(k)
        if not ok:
            return _chrome.refused(t("kernels_ui.simulation_failed", said="; ".join(said) or "?"))
        extra = [p for p in said if p not in k.packages]
        if extra:
            return _chrome.refused(t("kernels_ui.takes_others", names=", ".join(extra)))
        body.append(("  " + t("kernels_ui.simulated", command=" ".join(K.SIMULATE), names=", ".join(said) or "—"),
                     "body"))
    if K.last_fallback(k, kernels):
        body.append(("  " + t("kernels_ui.last_fallback"), "warn"))
    body += [("", "body"), ("    " + shlex.join(words + argv), "verbatim"), ("", "body"),
             ("  " + t("kernels_ui.remove_foot"), "info")]
    if _fl._read(stdscr, curses, t, _title(t, k.release), _fl._wrap(body, w), _COMMAND_KEYS, has_color,
                 topic="kernel_remove") != _keys.RUN:
        return _chrome.info(t("team_wizard.cancelled"))
    said_lines: "list[str]" = []
    try:
        if not K.asked(k.release, t=t, ask=lambda q: _chrome.ask_confirm(stdscr, curses, t, q),
                       say=said_lines.append):
            return _chrome.refused(" ".join(s.strip() for s in said_lines) or t("team_wizard.cancelled"))
    except (OSError, ValueError) as exc:
        said_lines.append(t("services_tui.not_asked", reason=str(exc) or type(exc).__name__))
    if not _chrome.ask_confirm(stdscr, curses, t, t("services_tui.confirm", command=shlex.join(words + argv))):
        return _chrome.info(t("team_wizard.cancelled"))
    code, last = switch.run_command(stdscr, words + argv)
    try:
        effect = K.ran(argv, k.release, code, t=t, say=said_lines.append)
    except (OSError, ValueError) as exc:
        said_lines.append(t("services_tui.not_recorded", reason=str(exc) or type(exc).__name__))
        effect = "done" if k.release not in K.releases() or not K.releases()[k.release].image else "not_done"
    tail = " ".join(s.strip() for s in said_lines if s.strip())
    if code == 0 and effect == "done":
        return _chrome.done(" ".join(x for x in (t("kernels_ui.removed", release=k.release), tail) if x))
    return _chrome.refused(" ".join(x for x in (t("kernels_ui.not_removed", release=k.release, code=code,
                                                    last=last or "—"), tail) if x))
