"""v0.50.0 — what BOB can list is chosen in a list, never typed (bob/tui/pick.py).

Asked by the user (11 December 2026), on the keys allowed into an account:
"il ne serait pas possible d'afficher la liste des clés disponibles et
permettre de sélectionner dans cette liste ?", then "il faudrait généraliser
ce comportement partout pour chaque situation équivalente". Chosen with the
user: the key to allow, the key of a new account, the closed values of the
assisted forms, the line ``i`` opens, APT's signed-by keyring.

The fake screen raises when its keys run out; no default key, ever.
"""

from __future__ import annotations

import subprocess

import pytest

from bob import apt_assist as A
from bob import i18n
from bob import ssh_keys as K
from bob.tui import pick
from tests.test_v0450_config_screen import _english, run  # noqa: F401 — the screen's fixture
from tests.test_v0450_masters_screen import DOWN, ENTER, ESC, _Curses, _Screen, keys
from tests.test_v0470_ssh_keys import ed, private, pub, rsa

#: The real reader of ssh-add -L: tests/conftest.py replaces it for every test.
_REAL_AGENT_KEYS = K.agent_public_keys


def t(key, **kw):
    return i18n.t(key, **kw)


def _choose(*items, **kw):
    scr = _Screen(keys(*items))
    got = pick.choose(scr, _Curses, t, False, "  title", "the head", topic="pick_value", **kw)
    return got, scr


# --- the list itself ---------------------------------------------------------------------------

def test_enter_takes_the_row_under_the_cursor():
    got, _scr = _choose(DOWN, ENTER, items=["a", "b", "c"])
    assert got == [1]


def test_esc_chooses_nothing():
    got, _scr = _choose(ESC, items=["a", "b"])
    assert got is None


def test_space_marks_and_enter_takes_the_marked_ones():
    got, scr = _choose(" ", DOWN, DOWN, " ", ENTER, items=["a", "b", "c"], many=True)
    assert got == [0, 2]
    assert any(" ✔  1  a" in f and " ✔  3  c" in f for f in scr.frames)


def test_a_marks_all_but_what_cannot_be_taken_and_u_unmarks():
    got, _scr = _choose("a", ENTER, items=["a", "b", "c"], many=True, unavailable={1})
    assert got == [0, 2]
    got, _scr = _choose("a", "u", ENTER, items=["a", "b", "c"], many=True, unavailable={1})
    assert got == [0]


def test_the_cursor_skips_a_row_that_cannot_be_taken():
    got, _scr = _choose(ENTER, items=["allowed", "free"], unavailable={0})
    assert got == [1]
    got, _scr = _choose(DOWN, ENTER, items=["a", "allowed", "c"], unavailable={1})
    assert got == [2]


def test_the_last_row_is_the_way_out_of_the_list():
    got, scr = _choose("G", ENTER, items=["a"], other="Type another…")
    assert got == pick.OTHER
    assert "Type another…" in scr.frames[0]


def test_the_cursor_starts_on_the_current_one():
    got, _scr = _choose(ENTER, items=["yes", "no"], current=(1,))
    assert got == [1]


def test_nothing_to_take_returns_at_once():
    got, scr = _choose(items=["allowed"], unavailable={0})
    assert got is None and scr.frames == []


def test_a_long_list_follows_its_cursor():
    items = [f"row {i}" for i in range(80)]
    got, scr = _choose("G", ENTER, items=items)
    assert got == [79]
    assert "row 79" in scr.frames[-1]


def test_value_says_the_current_one_and_returns_the_value():
    scr = _Screen(keys("G", ENTER))
    got = pick.value(scr, _Curses, t, False, "  title", "PermitRootLogin",
                     ("yes", "prohibit-password", "no"), ["prohibit-password"], topic="pick_value")
    assert got == ["no"]
    assert "2  prohibit-password  (current)" in scr.frames[0]
    assert "PermitRootLogin: the values it takes" in scr.frames[0]


def test_value_of_a_list_marks_the_words_it_holds():
    scr = _Screen(keys(ENTER))
    got = pick.value(scr, _Curses, t, False, "  title", "HISTCONTROL", ("ignorespace", "ignoredups", "erasedups"),
                     ["ignorespace", "erasedups"], many=True, topic="pick_value")
    assert got == ["ignorespace", "erasedups"]


def test_line_offers_the_lines_that_say_something_after_their_number():
    text = "# head\n\nPort 22\n; samba comment\n  PermitRootLogin no\n"
    scr = _Screen(keys(DOWN, ENTER))
    assert pick.line(scr, _Curses, t, False, "  title", text, comments="#;") == 5
    shown = scr.frames[0]
    assert "3  Port 22" in shown and "5    PermitRootLogin no" in shown
    assert "head" not in shown and "samba comment" not in shown


def test_line_of_a_file_without_one_is_zero_without_a_key():
    scr = _Screen(keys())
    assert pick.line(scr, _Curses, t, False, "  title", "# only\n\n") == 0


def test_a_line_is_shown_as_the_file_holds_it_never_coloured(monkeypatch):
    from bob import _names
    seen = {}

    def fake(stdscr, curses, t, has_color, title, head, items, **kw):
        seen["items"] = items
        return None
    monkeypatch.setattr(pick, "choose", fake)
    pick.line(_Screen(keys()), _Curses, t, False, "  title", "Banner /etc/issue.net\n")
    # The as-is mark: no tool's blue, no command's violet inside a file's line.
    assert seen["items"] == ["1  " + _names.as_is("Banner /etc/issue.net")]



# --- browse: Esc on what was opened comes back to the list -------------------------------------
# Asked by the user (11 December 2026): "il faudrait pouvoir revenir en arrière
# avec echap et sélectionner une autre entrée", then "il faut généraliser ce
# comportement partout où c'est pertinent" — i (ssh, bash, samba, apt) and a
# (apt sources, samba) open a line from a list and come back to it.

def test_browse_comes_back_to_the_list_on_the_line_opened_with_what_it_said():
    text = "Port 22\nX11Forwarding no\nBanner none\n"
    opened = []

    def panel(number, now):
        opened.append(number)
        return "said on the list" if number == 2 else ""
    scr = _Screen(keys(DOWN, ENTER, ENTER, DOWN, ENTER, ESC))
    assert pick.browse(scr, _Curses, t, False, "  title", text, panel) == ""
    # The second Enter opens the line the first one opened: the cursor stayed on it.
    assert opened == [2, 2, 3]
    assert any("said on the list" in f for f in scr.frames)


def test_browse_reads_the_file_again_before_each_list():
    versions = iter(["Port 22\n", "Port 22\nPort 2222\n"])
    seen = []

    def panel(number, now):
        seen.append(now)
        return ""
    scr = _Screen(keys(ENTER, DOWN, ENTER, ESC))
    pick.browse(scr, _Curses, t, False, "  title", lambda: next(versions), panel)
    # What the form wrote is offered at once; the panel gets the text as read then.
    assert seen == ["Port 22\n", "Port 22\nPort 2222\n"]
    assert any("2  Port 2222" in f for f in scr.frames)


def test_browse_says_a_file_it_cannot_read_again():
    calls = []

    def reread():
        calls.append(1)
        if len(calls) > 1:
            raise OSError("gone")
        return "Port 22\n"
    scr = _Screen(keys(ENTER))
    got = pick.browse(scr, _Curses, t, False, "  title", reread, lambda n, now: "")
    assert "could not be read again (gone)" in got

def test_bash_on_off_is_chosen():
    from bob import bash_assist as BA
    from bob import bash_knowledge as B
    from bob.tui import bash_assist as BT
    s = next(x for x in B.settings() if x.type == "onoff")
    scr = _Screen(keys("G", ENTER))
    assert BT._ask_value(scr, _Curses, t, False, "  title", s, "on") == BA.written_value(s, "off")
    assert "1  on  (current)" in scr.frames[0]


def test_bash_list_marks_its_words_and_writes_them_joined():
    from bob import bash_assist as BA
    from bob import bash_knowledge as B
    from bob.tui import bash_assist as BT
    s = next(x for x in B.settings() if x.name == "HISTCONTROL")
    scr = _Screen(keys(DOWN, " ", ENTER))           # ignorespace marked already; ignoredups added
    assert BT._ask_value(scr, _Curses, t, False, "  title", s, "ignorespace") == \
        BA.written_value(s, "ignorespace:ignoredups")


# --- the keys offered (--manage-config › SSH › Keys allowed, n) ----------------------------------

@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True, mode=0o700)
    monkeypatch.setattr(K, "_home", lambda: home)
    return home


@pytest.fixture
def allowed(home, monkeypatch):
    from bob import config_files as C
    monkeypatch.setattr(C, "_run", lambda argv, *, err_only=False: (0, "\n".join(
        f"256 SHA256:x{i} c (ED25519)" for i, line in enumerate(open(argv[-1]).read().splitlines())
        if line.strip() and not line.startswith("#"))))
    monkeypatch.setattr(C, "_root", lambda: False)
    monkeypatch.setenv("HOME", str(home))
    path = home / ".ssh" / "authorized_keys"
    path.write_text(pub(ed(2), "phone"))
    return path


@pytest.fixture
def agent(monkeypatch):
    held = [K.parse_pub(pub(ed(4), "work").strip()), K.parse_pub(pub(ed(5), "laptop").strip())]
    monkeypatch.setattr(K, "agent_public_keys", lambda: ("listed", held))


def test_n_offers_the_account_s_keys_and_the_agent_s(home, allowed, agent):
    (home / ".ssh" / "id_ed25519").write_text(private(ed(2)))
    (home / ".ssh" / "id_ed25519.pub").write_text(pub(ed(2), "phone"))
    (home / ".ssh" / "work.pub").write_text(pub(ed(4), "work"))
    scr = run("1", "3", "n", ESC, ESC, ESC, "q")
    listing = next(" ".join(f.split()) for f in scr.frames if "Paste a public key line…" in f)
    assert "1 Ed25519 phone ~/.ssh/id_ed25519, already allowed" in listing
    assert "2 Ed25519 work ~/.ssh/work, agent" in listing
    assert "3 Ed25519 laptop agent" in listing
    assert K.fingerprint(ed(5)) in listing


def test_marked_keys_are_allowed_together_after_one_confirmation(home, allowed, agent):
    (home / ".ssh" / "work.pub").write_text(pub(ed(4), "work"))
    scr = run("1", "3", "n", "a", ENTER, "y", ESC, ESC, "q")
    assert allowed.read_text() == pub(ed(2), "phone") + pub(ed(4), "work") + pub(ed(5), "laptop")
    asked = next(f for f in scr.frames if "Allow 2 key(s) into this account" in f)
    assert K.fingerprint(ed(4)) in asked and K.fingerprint(ed(5)) in asked
    assert any("2 key(s) added to ~/.ssh/authorized_keys, checked first" in f for f in scr.frames)


def test_a_key_already_allowed_is_not_taken(home, allowed, agent):
    (home / ".ssh" / "id_ed25519.pub").write_text(pub(ed(2), "phone"))
    run("1", "3", "n", ENTER, "y", ESC, ESC, "q")         # the cursor starts past "phone"
    assert allowed.read_text() == pub(ed(2), "phone") + pub(ed(4), "work")


def test_declined_writes_nothing(home, allowed, agent):
    run("1", "3", "n", ENTER, "n", ESC, ESC, "q")
    assert allowed.read_text() == pub(ed(2), "phone")


def test_an_agent_not_asked_is_said_and_paste_stays(home, allowed):
    scr = run("1", "3", "n", ESC, ESC, ESC, "q")       # tests/conftest.py: no SSH_AUTH_SOCK
    listing = next(f for f in scr.frames if "Paste a public key line…" in f)
    assert "The agent was not asked (no SSH_AUTH_SOCK in BOB's environment): its keys are not listed." in listing
    assert "No public key here" in listing


def test_offers_leave_out_a_pub_that_is_not_its_private_key(home):
    (home / ".ssh" / "id_ed25519").write_text(private(ed(1)))
    (home / ".ssh" / "id_ed25519.pub").write_text(pub(ed(9), "other"))
    (home / ".ssh" / "big.pub").write_text(pub(rsa(), "rsa"))
    found, state = K.offers(home, set())
    assert [o.comment for o in found] == ["rsa"] and state == "no_socket"


def test_an_offer_s_line_is_the_key_as_ssh_keygen_prints_it():
    o = K.Offer("ssh-ed25519", ed(3), "ann@example.invalid")
    assert o.line + "\n" == pub(ed(3), "ann@example.invalid")
    assert K.Offer("ssh-ed25519", ed(3), "").line + "\n" == pub(ed(3))


def test_added_lines_refuses_the_same_key_twice():
    assert K.added_lines(b"", [pub(ed(1)).strip(), pub(ed(2)).strip()]) == (pub(ed(1)) + pub(ed(2))).encode()
    with pytest.raises(K.SshKeyError):
        K.added_lines(b"", [pub(ed(1)).strip(), pub(ed(1), "again").strip()])


@pytest.mark.parametrize("code, out, expected", [
    (0, pub(ed(1), "a") + pub(ed(2), "b"), ("listed", 2)),
    (1, "The agent has no identities.\n", ("empty", 0)),
    (2, "", ("unreachable", 0)),
], ids=["listed", "empty", "unreachable"])
def test_ssh_add_capital_l_as_measured(monkeypatch, code, out, expected):
    # Measured on OpenSSH 9.6 (11 December 2026): an empty agent exits 1, a
    # socket that answers nothing exits 2.
    monkeypatch.setenv("SSH_AUTH_SOCK", "/nonexistent/agent.sock")
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/ssh-add")
    calls = []

    def fake(argv, **kw):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, code, out, "")
    monkeypatch.setattr(K.subprocess, "run", fake)
    state, held = _REAL_AGENT_KEYS()
    assert (state, len(held)) == expected and calls == [["/usr/bin/ssh-add", "-L"]]


def test_no_socket_no_ssh_add(monkeypatch):
    monkeypatch.delenv("SSH_AUTH_SOCK", raising=False)
    monkeypatch.setattr(K.subprocess, "run", lambda *a, **k: pytest.fail("ssh-add run"))
    assert _REAL_AGENT_KEYS() == ("no_socket", [])


# --- APT's keyrings --------------------------------------------------------------------------------

def test_keyrings_are_the_files_of_the_folders_sources_list_recommends(tmp_path):
    etc, share, gone, shut = (tmp_path / "kr" / n for n in ("etc", "share", "gone", "shut"))
    for d in (etc, share, shut):
        d.mkdir(parents=True)
    (etc / "a.gpg").write_text("x")
    (etc / "notes.txt").write_text("x")
    (share / "b.asc").write_text("x")
    (share / "c.pgp").write_text("x")
    (share / "sub.gpg").mkdir()
    shut.chmod(0)
    try:
        found, unread = A.keyrings((str(etc), str(share), str(gone), str(shut)))
    finally:
        shut.chmod(0o700)
    assert found == [str(etc / "a.gpg"), str(share / "b.asc"), str(share / "c.pgp")]
    assert unread == [str(shut)]


def test_the_folders_are_those_of_sources_list_5():
    assert A.KEYRING_DIRS == ("/etc/apt/keyrings", "/usr/share/keyrings")
