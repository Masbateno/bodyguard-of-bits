"""v0.59.0 (B-126 lot 4) — the one timed-rollback keep panel, shared by sshd's
guarded reload, ufw's on/off switch and its deny/logging apply, and nftables'
live load.

Each of those four carried its own near-identical copy of the same screen: a
change was made under an armed rollback, and the operator is asked, from a new
connection, to keep it (``y``), to put it back now (``n``), or to leave it armed
(Esc) so the rollback runs at its time — the rollback a cut connection cannot
stop. The copies drifted only in their words.

This is the mechanism, once. It knows no locale keys: every caller hands in its
own already-translated strings, so sshd still speaks of its reload, ufw of its
switch, nftables of its ruleset. v0.48.0's ``ssh_assist._keep_screen`` was the
template.
"""

from __future__ import annotations

from bob.tui import _keys


def keep_panel(stdscr, curses, t, has_color, *, keep_keys, title, token, lead,
               keep_ask, armed_how, topic, kept, too_late, now_texts,
               left_armed) -> str:
    """Draw the keep screen and act on the one key pressed.

    *lead* is the opening lines (success / failure / a note), each a
    ``(text, tone)`` pair already translated; *keep_ask* and *armed_how* are the
    two lines under them. On ``y``: :func:`config_files.rollback_keep` → *kept*,
    or *too_late* when it had already run. On ``n``:
    :func:`config_files.rollback_now`, whose outcome (``done``/``skipped``/
    ``failed``/``gone``) picks a line from *now_texts*. On Esc: *left_armed*.
    *keep_keys* is the key set the caller's screen announces (every caller's is
    the same keep/now/back set, kept on the caller so the key table still names
    it per screen)."""
    from bob import config_files as C
    from bob.tui import _chrome, _help
    from bob.tui import fixlog as _fl
    body = list(lead) + [("", "body"), ("  " + keep_ask, "warn"),
                         ("", "body"), ("  " + armed_how, "info")]
    body = _fl._wrap(body, stdscr.getmaxyx()[1])
    while True:
        _fl._draw(stdscr, curses, t, title, body, keep_keys, has_color, 0, None, "")
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, keep_keys)
        if _help.handled(act, stdscr, curses, t, has_color, topic):
            continue
        if act == _keys.CONFIRM:
            return _chrome.done(kept) if C.rollback_keep(token) else _chrome.refused(too_late)
        if act == _keys.ROLLBACK_NOW:
            got = C.rollback_now(token)
            return (_chrome.done if got == "done" else _chrome.refused)(now_texts[got])
        if act == _keys.BACK:
            return _chrome.info(left_armed)
