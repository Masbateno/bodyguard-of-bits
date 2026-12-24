"""The one key contract every BOB curses screen obeys.

Before v0.16.3 each wizard invented its own. `--explain` navigated with the
arrows alone, `--manage-logs` added PgUp/PgDn, the cron screens added `j`/`k`
and none of them had `g`/`G`; `Esc` went back in some screens and did nothing
in others; and the line telling the operator which keys exist was translated in
one wizard and hardcoded English in the other two — the class v0.15.3 closed
for `--help`, still open on every interactive screen.

They also disagreed about *where* to say it: `--manage-logs` and `--explain`
merged the title and the hints into the top banner, the cron wizards kept a
title on row 0 and a hint line on the last row.

So: one navigation floor on every screen that shows a list, one meaning per
key, one translated footer composed from the actions a screen declares — the
line and the bindings cannot drift apart, because a screen declares its actions
once and both are derived from that.

Modelled on ``bob/tui/_palette.py``, and for the same reason: the previous
arrangement was three copies that happened to agree, which is how the palette
defect stayed uniform and invisible.

This module never imports curses: the constants are resolved against a
module handed in by the caller. BOB must still import on a Python built
without curses, and two non-TUI modules import this one at top level on
the strength of that. tests/test_v0164_headless_import.py
holds it.
"""

from __future__ import annotations

# --- actions ---------------------------------------------------------------
# The value is the locale suffix under ``tui.keys.``.
MOVE     = "move"       #: ↑↓ / j k
PAGE     = "page"       #: PgUp / PgDn
EDGE     = "edge"       #: g / G
SELECT   = "select"     #: Enter
#: v0.44.0 (the user, 27 November 2026) — Enter on --manage-cron's list: it
#: opens the job to change it, so it says "edit", not "select".
EDIT     = "edit"       #: Enter
BACK     = "back"       #: Esc
QUIT     = "quit"       #: q
TOGGLE   = "toggle"     #: Space
ALL      = "all"        #: a
UNMARK   = "unmark"     #: u
DELETE   = "delete"     #: d
CHANGE   = "change"     #: c
SUMMARY  = "summary"    #: s — switch to the condensed view
FULL     = "full"       #: s — switch back to the whole log
CONFIRM  = "confirm"    #: y
NEW      = "new"        #: n
CREATE   = "create"     #: Enter, on a landing screen
SUBMIT   = "submit"     #: Enter, on a text-input screen
LANG     = "lang"       #: l — switch the interface language, landing screens only
BOOK     = "book"       #: m — open the email address book
#: v0.39.0 — the report preview's detached blocks and its notes.
NOTES    = "notes"      #: n — show/hide the notes block
ANNOTATE = "annotate"   #: a — manage the notes (add, edit, withdraw, purge)
COMPARE  = "compare"    #: c — show/hide the comparison with the previous report
HISTORY  = "history"    #: i — show/hide the history of this host's reports (h until 0.45.0)
NUMBERS  = "numbers"    #: # — show/hide line numbers
NOTE_ADD = "note_add"   #: a — add a note
NOTE_EDIT = "note_edit"  #: e — edit a note
NOTE_WITHDRAW = "note_withdraw"  #: r — withdraw a note
NOTE_PURGE = "note_purge"  #: p — purge a note's text
NOTE_JOURNAL = "note_journal"  #: v — show/hide every action on the notes
#: ← → — the neighbouring entry of the list a nested view was opened from,
#: without going back to it (v0.32.0, the --manage-logs preview: ← older log,
#: → newer). Arrows only: h/l would pair with jk but ``l`` is LANG, ``n``/``p``
#: collide with NEW, and ``[``/``]`` need AltGr on an AZERTY keyboard. PAGE is
#: the precedent for an action bound to special keys alone.
PEER     = "peer"
#: v0.39.0 — Tab in a text field that completes a path.
COMPLETE = "complete"
#: v0.40.0 — r, on the journal of --fix --apply: the lines the system log
#: holds and the journal no longer does (the proof of a cut).
REMOVED  = "removed"
#: v0.40.0 (B-032) — b, in the report preview: show/hide the computation of
#: the score, as --breakdown prints it.
BREAKDOWN = "breakdown"
EXPAND = "expand"       #: t — every block of the preview at once (v0.43.0)
CEILING = "ceiling"     #: p — the reports' size ceiling (v0.43.0)
#: v0.44.0 (B-051, asked by the user) — F2 to F5 open another wizard, Ctrl+G a
#: small selector of them. Measured by the user (27 November 2026): all five
#: keys reach curses in a local terminal, over ``ssh -t``, in tmux, and in tmux
#: over ssh. Declared in LANDING_EXIT alone: the user (27 November 2026, the
#: same day) wants them on a wizard's landing screen only — a screen below one
#: neither announces nor acts on them. Only a screen that announces it acts.
SCREENS = "screens"
#: v0.44.0 (asked by the user, 27 November 2026) — Esc on a wizard's landing
#: screen opens ``bob --bob-tui``, the menu of every wizard, wherever the wizard
#: was opened from: an exception to "Esc goes back one step", written down in
#: CONVENTIONS.md. A landing screen declares it (``LANDING_EXIT``); a screen
#: below one declares BACK; never both.
HOME = "home"
#: v0.45.0 (B-058, asked by the user, 28 November 2026) — r on the screen that
#: says a wizard needs root (``bob --bob-tui`` run without it): relaunch the
#: whole menu with sudo (or doas), on that wizard. sudo asks for the password
#: itself; BOB never sees it. Announced, with the exact command, or absent.
ROOT = "root"
#: v0.45.0 (B-052) — the team's notepads: e edits one (as the calling
#: account), p its permissions (who may read, who may write).
#: v0.45.0 (B-059, asked by the user, 29 November 2026) — h on every wizard
#: screen but a text field: what this screen is for, its context, said plainly.
#: The report preview's history moved from h to i (decided the same night).
HELP = "help"
NOTEPAD_EDIT = "notepad_edit"
PERMS = "perms"
#: v0.45.0 (B-049) — the masters' screen of --manage-team: t hands the
#: master role over (transmettre).
HANDOVER = "handover"
#: v0.45.0 (asked by the user, 29 November 2026) — e, wherever BOB mails: a
#: test message to the address under the cursor (bob/mail_probe.py).
TEST_MAIL = "test_mail"
#: v0.45.0 (B-048) — bob --manage-config: e edits a file (through the editor,
#: validated before it is written), c its copies, r restores one, p the path
#: of the tool's main file.
CONFIG_EDIT = "config_edit"
COPIES = "copies"
RESTORE = "restore"
PATH = "path"
#: v0.59.0 (B-125) — o compares a system file with what its package shipped
#: (offline) and, when it drifted, restores that original.
ORIGIN = "origin"
#: v0.46.0 (B-060, decided with the user, 4 December 2026) — x runs the
#: commands a screen shows (the team's group): their exact words first, then
#: a confirmation.
RUN = "run"
#: v0.47.0 (B-069) — a key's sheet in --manage-config: c its comment, p its
#: passphrase, a the agent (load, or unload), d retires it (moved, never deleted).
KEY_COMMENT = "key_comment"
PASSPHRASE = "passphrase"
AGENT = "agent"
#: v0.48.0 (B-070) — the view of an sshd or ssh file in --manage-config: i
#: opens the knowledge base's panel of one line's directive.
KNOWLEDGE = "knowledge"
RETIRE = "retire"
#: v0.48.0 (B-071) — the assisted edit: a in an sshd or ssh file's view;
#: on its form, d takes a field's line out, w shows what will be written;
#: after sshd's reload, n gives the former text back at once.
ASSIST = "assist"
FIELD_REMOVE = "field_remove"
FORM_WRITE = "form_write"
ROLLBACK_NOW = "rollback_now"
#: --manage-config's home: t, the timed rollback's delay.
ROLLBACK_DELAY = "rollback_delay"
#: v0.49.0 (B-072, decided with the user, 5 December 2026) — c on
#: --manage-team's team screen: the team's group under another name (it was
#: the menu's fifth entry); c, not r, which relaunches with root.
RENAME_GROUP = "rename_group"
#: v0.49.0 (asked by the user, 5 December 2026) — t on the menu of --bob-tui:
#: the table of every key, screen by screen (bob/tui/key_table.py).
KEY_TABLE = "key_table"
#: v0.50.0 (B-064, decided with the user, 11 December 2026) — + on
#: --manage-team's team screen: an account that does not exist yet, made
#: through the person's own sudo or doas (bob/tui/account_new.py).
NEW_ACCOUNT = "new_account"
#: v0.50.0 (B-047) — the secret notepad: c re-encrypts it for the declared
#: keys (a master; not r, which relaunches with root), m declares your key.
REENCRYPT = "reencrypt"
MY_KEY = "my_key"
#: v0.51.0 (B-076, decided with the user, 12 December 2026) — bob
#: --manage-services: on a service's sheet, Space starts or stops it (the switch the
#: user asked for), r restarts it, c reloads its configuration, b enables or
#: disables it at boot. r is the sheet's own there: the relaunch with root is
#: not offered on it (sudo or doas runs each command already).
#: The same day (asked by the user: "an option to show only the installed
#: services", then "one key only to switch between the views"): v goes
#: round the list's views — the installed services (the default), those one
#: enables, disables or masks and whatever runs, every unit — its label the
#: view it leads to; v, "vue" and "view" alike. Then ("a view one
#: customises"): * adds the service under the cursor to the person's own
#: selection, or removes it — ★ marks it, as the key's glyph recalls.
SVC_VIEW = "svc_view"
SVC_PICK = "svc_pick"
SVC_SWITCH = "svc_switch"
SVC_RESTART = "svc_restart"
SVC_RELOAD = "svc_reload"
SVC_BOOT = "svc_boot"
#: v0.52.0 (decided with the user, 13 December 2026) — the menu of --bob-tui
#: beside this host's summary: Tab gives the arrows to the other column
#: (labelled with the column it leads to), r reads the summary again.
FOCUS = "focus"
REREAD = "reread"
#: v0.59.0 (B-126 lot 3, the user, 24 December 2026) — Space on the ufw screen:
#: the on/off switch. It enables ufw (keeping the SSH ports first, under an
#: armed rollback) or disables it, by what ufw's state is now.
UFW_SWITCH = "ufw_switch"

#: v0.59.0 (B-126 lot 3, 24 December 2026) — apply the selected ufw hardening
#: action (deny-incoming or logging) live, under an armed rollback.
UFW_APPLY = "ufw_apply"


#: v0.46.0 (user, 4 December 2026) — set by bob/tui/switch.py's root_offer
#: while a wizard runs without root and the menu can be relaunched with it:
#: ``(wizard, tool)``, None otherwise. r is then announced and accepted on
#: each of its screens that announces h and leaves r free.
_ROOT_OFFER: "tuple[str, str] | None" = None


class RelaunchAsRoot(Exception):
    """Raised by :func:`resolve` when r is pressed in a wizard offered a
    relaunch with root (:data:`_ROOT_OFFER`); its ``run`` relaunches."""


def _root_offered(actions: "tuple[str, ...]") -> bool:
    """Whether r relaunches with root on a screen declaring *actions*: a
    wizard's screen (it announces h — not a confirmation, not a typed line)
    where r means nothing else."""
    return (_ROOT_OFFER is not None and HELP in actions and ROOT not in actions
            and not any(ord("r") in _literal(a) for a in actions))


def with_root(actions: "tuple[str, ...]") -> "tuple[str, ...]":
    """*actions* with r before h when it is offered (:func:`_root_offered`)."""
    if not _root_offered(actions):
        return actions
    i = actions.index(HELP)
    return actions[:i] + (ROOT,) + actions[i:]


def root_pressed(ch: int, actions: "tuple[str, ...]") -> None:
    """Raise :class:`RelaunchAsRoot` when *ch* is r and r is offered on a
    screen declaring *actions* — :func:`resolve` calls it, and so must a
    screen reading its keys by hand under a banner drawn from *actions*
    (bob/tui/cron.py's choice screen, which --manage-team and
    --manage-config borrow: measured on the real Mint, 4 December 2026, r
    announced there and taken by nothing)."""
    if _root_offered(actions) and ch in _LITERAL[ROOT]:
        raise RelaunchAsRoot()


def root_hint(t) -> str:
    """What a refusal for want of root adds when r is offered: how to get it."""
    if _ROOT_OFFER is None:
        return ""
    return " — " + t("switch.r_hint", tool=_ROOT_OFFER[1])


class SwitchScreen(Exception):
    """Raised by :func:`resolve` when a switch key is pressed on a screen that
    announces it — a landing screen: the wizard is left, and the switcher
    (``bob/tui/switch.py``) opens *target* — or the selector, for ``None``."""

    def __init__(self, target: "str | None"):
        super().__init__(target)
        self.target = target


#: The wizard each function key opens. Ctrl+G (7) opens the selector.
#: v0.45.0 (the user, 29 November 2026) — the menu's order, the keys following it.
SWITCH_KEYS = (("KEY_F2", "team"), ("KEY_F3", "cron"), ("KEY_F4", "logs"), ("KEY_F5", "config"),
               ("KEY_F6", "explain"), ("KEY_F7", "audit"), ("KEY_F8", "services"))
CTRL_G = 7


def switch_request(curses, ch) -> "tuple[bool, str | None]":
    """``(True, target)`` when *ch* is a switch key — *target* None for the
    selector — else ``(False, None)``. A ``str`` from ``get_wch`` is accepted.
    A fake curses without the function-key constants matches none of them."""
    if isinstance(ch, str):
        ch = ord(ch) if len(ch) == 1 else -1
    if ch == CTRL_G:
        return True, None
    for name, target in SWITCH_KEYS:
        if ch == getattr(curses, name, None):
            return True, target
    return False, None
#: v0.39.0 (user, 19 November 2026: the keys a screen accepts are exactly the
#: keys it announces) — a numbered menu's digits, announced with the menu's own
#: range: ``pick(4)`` is drawn "1-4" and binds 1 to 4, never 5. The digits were
#: accepted and never announced.
_PICK = "pick:"


def pick(count: int) -> str:
    """The action choosing one of *count* numbered entries by its digit."""
    return f"{_PICK}{max(1, min(9, count))}"


def _pick_count(action: str) -> int:
    return int(action[len(_PICK):]) if action.startswith(_PICK) else 0


#: v0.49.0 (B-075, decided by the user, 5 December 2026) — a key label names
#: what the key acts on. ``n`` and ``d`` serve on many screens (a job, a key, a
#: member, a report…): ``labelled(DELETE, "report")`` is ``d`` with the label
#: ``tui.keys.delete_report``. Its key, glyph and conflicts are the action's;
#: :func:`resolve` returns the action itself, so screens compare as before.
_OBJECT = "@"


def labelled(action: str, obj: str) -> str:
    """*action* announced with its object's own label."""
    return f"{action}{_OBJECT}{obj}"


def base(action: str) -> str:
    """The action under a :func:`labelled` one (itself otherwise)."""
    return action.split(_OBJECT, 1)[0]

#: Every screen that renders a list gets these three, in this order. A screen
#: that scrolls but cannot page is a screen whose behaviour depends on which
#: wizard the operator happens to be in.
NAVIGATION = (MOVE, PAGE, EDGE)

#: ``q`` quits, and only from a wizard's first screen. Deeper in, ``Esc`` goes
#: back one step and nothing leaves outright: a single keystroke should not
#: abandon a half-entered cron job from three screens down. So a landing screen
#: declares QUIT and not BACK — it has nowhere to go back to — and every screen
#: below it declares BACK and not QUIT. v0.44.0 (the user, 27 November 2026):
#: a landing screen's Esc is HOME — the menu of every wizard, ``bob --bob-tui``.
LANDING_EXIT = (SCREENS, HOME, LANG, QUIT)
NESTED_EXIT  = (BACK,)

#: ``tui.keys.lang`` deliberately holds the name of the *other* language, in
#: that language: en.json says "Français", fr.json says "English". Read in the
#: current locale it therefore names the language ``l`` switches *to*, which is
#: what an operator needs to see, and it needs no special case in the composer.
#:
#: The switch exists because these wizards run under ``sudo``, and sudo resets
#: the environment: an operator whose shell is French can land in an English
#: wizard through no choice of their own, with no way out but Ctrl-C and a
#: re-run with ``--french``.

#: What each action is bound to. Curses constants are resolved lazily so this
#: module stays importable without a terminal (and without curses at all, on
#: a Python built without it).
_LITERAL: "dict[str, tuple[int, ...]]" = {
    MOVE:    tuple(ord(c) for c in "jkJK"),
    EDGE:    (ord("g"), ord("G")),
    SELECT:  (10, 13),
    EDIT:    (10, 13),
    CREATE:  (10, 13),
    SUBMIT:  (10, 13),
    BACK:    (27,),
    QUIT:    (ord("q"), ord("Q")),
    TOGGLE:  (ord(" "),),
    ALL:     (ord("a"), ord("A")),
    UNMARK:  (ord("u"), ord("U")),
    DELETE:  (ord("d"), ord("D")),
    CHANGE:  (ord("c"), ord("C")),
    SUMMARY: (ord("s"), ord("S")),
    FULL:    (ord("s"), ord("S")),
    CONFIRM: (ord("y"), ord("Y")),
    NEW:     (ord("n"), ord("N")),
    LANG:    (ord("l"), ord("L")),
    BOOK:    (ord("m"), ord("M")),
    NOTES:   (ord("n"), ord("N")),
    ANNOTATE: (ord("a"), ord("A")),
    COMPARE: (ord("c"), ord("C")),
    HISTORY: (ord("i"), ord("I")),
    NUMBERS: (ord("#"),),
    NOTE_ADD: (ord("a"), ord("A")),
    NOTE_EDIT: (ord("e"), ord("E")),
    NOTE_WITHDRAW: (ord("r"), ord("R")),
    NOTE_PURGE: (ord("p"), ord("P")),
    NOTE_JOURNAL: (ord("v"), ord("V")),
    COMPLETE: (9,),
    REMOVED: (ord("r"), ord("R")),
    BREAKDOWN: (ord("b"), ord("B")),
    EXPAND: (ord("t"), ord("T")),
    CEILING: (ord("p"), ord("P")),
    SCREENS: (CTRL_G,),
    HOME: (27,),
    ROOT: (ord("r"), ord("R")),
    NOTEPAD_EDIT: (ord("e"), ord("E")),
    HELP: (ord("h"), ord("H")),
    PERMS: (ord("p"), ord("P")),
    HANDOVER: (ord("t"), ord("T")),
    TEST_MAIL: (ord("e"), ord("E")),
    CONFIG_EDIT: (ord("e"), ord("E")),
    COPIES: (ord("c"), ord("C")),
    RESTORE: (ord("r"), ord("R")),
    ORIGIN: (ord("o"), ord("O")),
    PATH: (ord("p"), ord("P")),
    RUN: (ord("x"), ord("X")),
    KEY_COMMENT: (ord("c"), ord("C")),
    PASSPHRASE: (ord("p"), ord("P")),
    AGENT: (ord("a"), ord("A")),
    RETIRE: (ord("d"), ord("D")),
    KNOWLEDGE: (ord("i"), ord("I")),
    ASSIST: (ord("a"), ord("A")),
    FIELD_REMOVE: (ord("d"), ord("D")),
    FORM_WRITE: (ord("w"), ord("W")),
    ROLLBACK_NOW: (ord("n"), ord("N")),
    ROLLBACK_DELAY: (ord("t"), ord("T")),
    RENAME_GROUP: (ord("c"), ord("C")),
    KEY_TABLE: (ord("t"), ord("T")),
    NEW_ACCOUNT: (ord("+"),),
    REENCRYPT: (ord("c"), ord("C")),
    MY_KEY: (ord("m"), ord("M")),
    SVC_VIEW: (ord("v"), ord("V")),
    SVC_PICK: (ord("*"),),
    SVC_SWITCH: (ord(" "),),
    SVC_RESTART: (ord("r"), ord("R")),
    SVC_RELOAD: (ord("c"), ord("C")),
    SVC_BOOT: (ord("b"), ord("B")),
    FOCUS: (9,),
    REREAD: (ord("r"), ord("R")),
    UFW_SWITCH: (ord(" "),),
    UFW_APPLY: (ord("a"), ord("A")),
}

#: The glyph cluster shown for each action. Navigation is drawn without a
#: label — the arrows say what they do — so the footer fits 80 columns in both
#: locales with room for a screen's own actions.
_GLYPH = {
    MOVE: "↑↓ jk", PAGE: "PgUp/PgDn", EDGE: "g/G",
    SELECT: "⏎", EDIT: "⏎", CREATE: "⏎", SUBMIT: "⏎", BACK: "Esc", QUIT: "q",
    TOGGLE: "Spc", ALL: "a", UNMARK: "u", DELETE: "d",
    CHANGE: "c", SUMMARY: "s", FULL: "s", CONFIRM: "y", NEW: "n", LANG: "l", BOOK: "m",
    PEER: "←/→",
    NOTES: "n", ANNOTATE: "a", COMPARE: "c", HISTORY: "i", NUMBERS: "#",
    NOTE_ADD: "a", NOTE_EDIT: "e", NOTE_WITHDRAW: "r", NOTE_PURGE: "p", NOTE_JOURNAL: "v",
    COMPLETE: "Tab", REMOVED: "r", BREAKDOWN: "b", EXPAND: "t", CEILING: "p",
    SCREENS: "F2-F8 ^G",
    HOME: "Esc",
    ROOT: "r",
    NOTEPAD_EDIT: "e",
    HELP: "h",
    PERMS: "p",
    HANDOVER: "t",
    TEST_MAIL: "e",
    CONFIG_EDIT: "e",
    COPIES: "c",
    RESTORE: "r",
    ORIGIN: "o",
    PATH: "p",
    RUN: "x",
    KEY_COMMENT: "c",
    PASSPHRASE: "p",
    AGENT: "a",
    RETIRE: "d",
    KNOWLEDGE: "i",
    ASSIST: "a",
    FIELD_REMOVE: "d",
    FORM_WRITE: "w",
    ROLLBACK_NOW: "n",
    ROLLBACK_DELAY: "t",
    RENAME_GROUP: "c",
    KEY_TABLE: "t",
    NEW_ACCOUNT: "+",
    REENCRYPT: "c",
    MY_KEY: "m",
    SVC_VIEW: "v",
    SVC_PICK: "*",
    SVC_SWITCH: "Spc",
    SVC_RESTART: "r",
    SVC_RELOAD: "c",
    SVC_BOOT: "b",
    FOCUS: "Tab",
    REREAD: "r",
    UFW_SWITCH: "Spc",
    UFW_APPLY: "a",
}


def _literal(action: str) -> "tuple[int, ...]":
    """The plain keys *action* binds — a numbered menu's digits included."""
    count = _pick_count(action)
    if count:
        return tuple(range(ord("1"), ord("1") + count))
    return _LITERAL.get(base(action), ())


def _glyph(action: str) -> str:
    count = _pick_count(action)
    if count:
        return "1" if count == 1 else f"1-{count}"
    return _GLYPH[base(action)]


def _label_key(action: str) -> str:
    return "tui.keys.pick" if _pick_count(action) else "tui.keys." + action.replace(_OBJECT, "_")


#: The curses constants each action is bound to, by name.
_SPECIAL = {
    MOVE: ("KEY_UP", "KEY_DOWN"),
    PAGE: ("KEY_PPAGE", "KEY_NPAGE"),
    PEER: ("KEY_LEFT", "KEY_RIGHT"),
    SELECT: ("KEY_ENTER",),
    EDIT: ("KEY_ENTER",),
    CREATE: ("KEY_ENTER",),
    SUBMIT: ("KEY_ENTER",),
}


def _special(curses, action: str) -> "tuple[int, ...]":
    """Curses key constants for *action*, resolved against a live module.

    v0.32.0 — only *action*'s own names are looked up. The table used to be
    built whole on every call, so resolving Enter read KEY_LEFT too.
    """
    return tuple(getattr(curses, name) for name in _SPECIAL.get(base(action), ()))


#: v0.33.0 — the arrow and page keys a terminal sends when it ignores the
#: keypad mode curses asks for (smkx): ``ESC [ A`` instead of ``ESC O A``.
#: curses knows only the form terminfo declares, so it returned Esc, then
#: ``[``, then the letter — read as BACK, then as the action bound to that
#: letter: ↑ as ``A`` (mark all), ← as ``D`` (delete), measured in a pty on
#: Linux Mint 22.3 (0.32.0). Both introducers are accepted (CSI ``[`` and SS3
#: ``O``); the tilde forms carry the page and home/end keys.
_FINAL = {"A": "KEY_UP", "B": "KEY_DOWN", "C": "KEY_RIGHT", "D": "KEY_LEFT",
          "H": "KEY_HOME", "F": "KEY_END"}
_TILDE = {"5": "KEY_PPAGE", "6": "KEY_NPAGE", "1": "KEY_HOME", "7": "KEY_HOME",
          "4": "KEY_END", "8": "KEY_END"}


def complete_escape(win, curses, ch: int) -> int:
    """*ch* as read; when it is Esc and an arrow or page sequence follows in
    the input already received, that key instead. Nothing waits: the bytes of
    a sequence arrive together, so an Esc pressed alone stays BACK. Bytes that
    form no known sequence are pushed back, in order."""
    if ch != 27 or not hasattr(win, "nodelay"):
        return ch                           # a window that cannot be read without waiting is not peeked
    seq: "list[int]" = []
    win.nodelay(True)
    try:
        while len(seq) < 4:
            nxt = win.getch()
            if nxt == -1:
                break
            seq.append(nxt)
            if len(seq) > 1 and not 48 <= nxt <= 57:
                break                       # a final byte ends the sequence
    finally:
        win.nodelay(False)
    text = "".join(chr(c) for c in seq if 0 <= c < 256)
    name = None
    if len(text) == 2 and text[0] in "[O":
        name = _FINAL.get(text[1])
    elif len(text) == 3 and text[0] == "[" and text[2] == "~":
        name = _TILDE.get(text[1])
    key = getattr(curses, name, None) if name else None
    if key is not None:
        return key
    for c in reversed(seq):
        curses.ungetch(c)
    return 27


def resolve(curses, ch: int, actions: "tuple[str, ...]") -> "str | None":
    """Which declared action *ch* triggers, or None.

    Order matters only in that a screen must not declare two actions sharing a
    key; :func:`conflicts` is the guard for that.
    """
    if SCREENS in actions:
        hit, target = switch_request(curses, ch)
        if hit:
            raise SwitchScreen(target)
    if HOME in actions and ch == 27:
        raise SwitchScreen("hub")
    root_pressed(ch, actions)               # v0.46.0 — r, when the menu offers it
    for action in actions:
        if ch in _literal(action) or ch in _special(curses, action):
            return base(action)
    return None


def accepted(curses, actions: "tuple[str, ...]") -> "set[int]":
    """Every key code a screen declaring *actions* answers to — and so the only
    ones it may answer to (v0.39.0, CONVENTIONS.md "keys"). ↑↓ ride on MOVE,
    PgUp/PgDn on PAGE, ←/→ on PEER."""
    keys: "set[int]" = set()
    for action in with_root(actions):
        keys.update(_literal(action))
        keys.update(_special(curses, action))
        if action == SCREENS:
            keys.update(k for name, _t in SWITCH_KEYS
                        if (k := getattr(curses, name, None)) is not None)
    return keys


def direction(curses, ch: int) -> int:
    """-1 for up, +1 for down, 0 otherwise — for MOVE and PAGE alike."""
    if ch in (curses.KEY_UP, curses.KEY_PPAGE, ord("k"), ord("K")):
        return -1
    if ch in (curses.KEY_DOWN, curses.KEY_NPAGE, ord("j"), ord("J")):
        return 1
    return 0


def side(curses, ch: int) -> int:
    """-1 for ←, +1 for →, 0 otherwise — for PEER."""
    if ch == curses.KEY_LEFT:
        return -1
    if ch == curses.KEY_RIGHT:
        return 1
    return 0


def is_top(ch: int) -> bool:
    """``g`` means top, ``G`` means bottom — the pager convention."""
    return ch == ord("g")


def conflicts(actions: "tuple[str, ...]") -> "list[str]":
    """Actions in *actions* that share a literal key with another."""
    seen: "dict[int, str]" = {}
    clash = []
    for action in actions:
        for key in _literal(action):
            if key in seen and base(seen[key]) != base(action):
                clash.append(f"{action} and {seen[key]} both bind {key!r}")
            seen[key] = action
    return clash


def footer_lines(t, actions: "tuple[str, ...]", width: int = 78) -> "list[str]":
    """The hint lines for a screen declaring *actions*, translated.

    Navigation is drawn as a bare glyph cluster; everything else carries its
    label, because ``d`` and ``c`` mean nothing on their own.

    Returns one line, or two when the actions do not fit. Wrapping rather than
    truncating is the point: ``--manage-logs`` declares seven actions and its
    line runs to 88 columns in English and 105 in French, so a ``[:w]`` slice
    would silently eat the exit hint — the one an operator needs most, and the
    one they cannot guess.
    """
    return [line for line, _caps in footer_layout(t, actions, width)]


def footer_layout(t, actions: "tuple[str, ...]", width: int = 78
                  ) -> "list[tuple[str, list[tuple[int, int]]]]":
    """The hint lines of :func:`footer_lines`, each with its key caps.

    v0.40.0 (user, 20 November 2026) — a cap is ``(start, end)``, a column span
    of the line covering one key: each navigation key tight on its glyph (they
    are one space apart), each action's glyph with the space on each side. The text is the
    very text footer_lines always returned — no width moves, no wrap moves —
    and the chrome paints the caps in their own colour so a key cannot run
    into its neighbour's label.
    """
    actions = with_root(actions)            # v0.46.0 — r, when the menu offers it
    nav = [_glyph(a) for a in actions if a in NAVIGATION]
    # (text, its caps as spans relative to the part's start). The navigation
    # cluster gives each of its keys a cap of its own, tight on the glyph: its
    # keys are one space apart, and padded caps would merge into one white block
    # (the user, 20 November 2026). An action's cap takes the space on each side.
    nav_caps, offset = [], 0
    for glyph in nav:
        nav_caps.append((offset, offset + len(glyph)))
        offset += len(glyph) + 1
    parts = ([(" ".join(nav), nav_caps)] if nav else []) + [
        (f"{_glyph(a)} {t(_label_key(a))}", [(-1, len(_glyph(a)) + 1)])
        for a in actions if a not in NAVIGATION
    ]
    sep = "   "

    def line(chunk):
        text, caps, col = "  ", [], 2
        for i, (part, part_caps) in enumerate(chunk):
            if i:
                text += sep
                col += len(sep)
            caps.extend((col + start, col + end) for start, end in part_caps)
            text += part
            col += len(part)
        return text, caps

    first = line(parts)
    if len(first[0]) <= width or len(parts) < 2:
        return [first]

    # Split on the last separator that still fits, so no cluster is broken —
    # and again on what is left, as long as it does not fit (v0.43.0: the
    # preview's French banner ran to 84 columns on its second line once `t`
    # joined it; two lines were all this split had ever made). One or two
    # lines that fit are cut exactly as before.
    out = []
    rest = parts
    while len(line(rest)[0]) > width and len(rest) > 1:
        cut = len(rest) - 1
        while cut > 1 and len(line(rest[:cut])[0]) > width:
            cut -= 1
        out.append(line(rest[:cut]))
        rest = rest[cut:]
    out.append(line(rest))
    return out


def footer(t, actions: "tuple[str, ...]", width: int = 78) -> str:
    """Single-line convenience for screens that declare few enough actions."""
    return footer_lines(t, actions, width)[0]

def toggle_language(config=None) -> str:
    """Switch the interface between the two shipped locales, live.

    ``t`` handed to every screen is ``bob.i18n.t``, a module function reading a
    module global, so re-initialising swaps every string on the next redraw
    with no plumbing: the screens already hold the right object.

    When a *config* is given its ``lang`` follows. That matters for
    ``--install-cron``, whose language screen defaults to the installing
    session's locale — without this, switching the display to French would
    leave the generated cron job still pinned to English, and the wizard would
    contradict itself on the very screen that asks the question.

    Returns the code now in force.
    """
    from bob import i18n

    new = "fr" if i18n.current_lang() == "en" else "en"
    i18n.init(new)
    if config is not None:
        config.lang = new
    return new
