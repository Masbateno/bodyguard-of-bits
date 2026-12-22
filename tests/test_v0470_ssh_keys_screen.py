"""v0.47.0 (B-069) — the ssh entry of bob --manage-config, key by key: its menu,
the keys' list, a key's sheet. The fake screen raises when its keys run out."""

from __future__ import annotations

import pytest

from bob import ssh_keys as K
from tests.test_v0450_config_screen import _english, run  # noqa: F401 — the screen's fixture
from tests.test_v0450_masters_screen import DOWN, ENTER, ESC, _KeysRanOut, _Screen, keys
from tests.test_v0470_ssh_keys import ed, private, pub, rsa


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".ssh").mkdir(mode=0o700)
    monkeypatch.setattr(K, "_home", lambda: home)
    return home


def test_ssh_opens_a_menu_its_files_and_your_keys(home):
    (home / ".ssh" / "id_ed25519").write_text(private(ed()))
    scr = run("1", ESC, "q")
    menu = scr.frames[1]
    assert "1  📄 Files — " in menu and "2  🔑 Your keys — 1 key(s)" in menu
    # v0.48.0 (B-070) — 5, the knowledge base.
    assert "5  📖 Directives — 46 server and 25 client directives" in menu
    assert "1-5 by number" in menu and "Esc back" in menu


def test_the_list_then_a_key_s_sheet(home):
    (home / ".ssh" / "id_ed25519").write_text(private(ed(), b"aes256-ctr"))
    (home / ".ssh" / "id_ed25519.pub").write_text(pub(ed(), "git — alice@box"))
    (home / ".ssh" / "old_rsa").write_text(private(rsa()))
    scr = run("1", "2", DOWN, ENTER, ESC, ESC, ESC, "q")
    listing = scr.frames[2]
    assert "🔒 id_ed25519" in listing and "Ed25519, 256 bits" in listing and "git — alice@box" in listing
    assert "⚠ old_rsa" in listing and "RSA, 3072 bits" in listing
    sheet = next(f for f in scr.frames if "Fingerprint" in f)
    assert "old_rsa" in sheet and K.fingerprint(rsa()) in sheet and "Made outside BOB" in sheet


def test_no_keys_and_an_unreadable_folder_are_told_apart(home):
    assert "No key in ~/.ssh." in run("1", "2", ESC, ESC, "q").frames[2]
    (home / ".ssh").chmod(0)
    try:
        if K.keys(home, agent=False).folder != "unreadable":
            pytest.skip("root reads a 000 folder")
        shown = run("1", "2", ESC, ESC, "q").frames[2]
        assert "~/.ssh could not be read" in shown and "No key" not in shown
    finally:
        (home / ".ssh").chmod(0o700)


def test_h_on_each_new_screen(home):
    (home / ".ssh" / "k").write_text(private(ed()))
    scr = run("1", "h", ESC, "2", "h", ESC, ENTER, "h", ESC, ESC, ESC, ESC, "q")
    flat = [" ".join(f.split()) for f in scr.frames]
    assert any("help — SSH" in f and "2 Your keys" in f for f in flat)
    assert any("help — Your keys" in f and "🔒" in f for f in flat)
    assert any("help — A key" in f and "Not measured" in f for f in flat)


def test_the_keys_screen_never_asks_one_key_more(home):
    with pytest.raises(_KeysRanOut):
        from bob.tui import config as screen
        from tests.test_v0450_config_screen import t
        screen.run(_Screen(keys("1", "2")), None, t)



@pytest.fixture
def keygen(monkeypatch):
    """ssh-keygen as the screen runs it (switch._as_root): the command and the
    pause line kept; the key written as ssh-keygen would, or not."""
    from bob.tui import switch
    seen = {}

    def fake(stdscr, argv, runner=None, paused=None):
        seen.update(argv=argv, paused=paused)
        if seen.get("code", 0) == 0:
            path = argv[argv.index("-f") + 1]
            open(path, "w").write(private(ed(7), seen.get("cipher", b"aes256-ctr")))
            open(path + ".pub", "w").write(pub(ed(7), argv[argv.index("-C") + 1]))
        return seen.get("code", 0), seen.get("err", "")
    monkeypatch.setattr(switch, "_as_root", fake)
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(K, "account_and_host", lambda: ("alice", "box"))
    return seen


def test_n_makes_a_key_records_it_and_opens_its_sheet(home, keygen):
    scr = run("1", "2", "n", ENTER, *"git", ENTER, ENTER, ENTER, "y", ESC, ESC, ESC, "q")
    assert keygen["argv"][1:3] == ["-t", "ed25519"] and keygen["argv"][-1] == str(home / ".ssh" / "id_ed25519_git")
    assert "ssh-keygen asks here for the new key's passphrase" in keygen["paused"]
    assert "-f ~/.ssh/id_ed25519_git" in keygen["paused"]
    confirm = next(f for f in scr.frames if "Run ssh-keygen" in f)
    assert "-C 'git — alice@box — " in confirm
    sheet = next(f for f in scr.frames if "Key id_ed25519_git made" in f)
    assert "BOB's register says" in sheet and "Purpose: git" in sheet and "Public key, to install on a server" in sheet
    assert K.read_registry(home)[0][K.fingerprint(ed(7))]["usage"] == "git"


def test_a_key_without_passphrase_is_said_when_made(home, keygen):
    keygen["cipher"] = b"none"
    scr = run("1", "2", "n", ENTER, ENTER, ENTER, ENTER, "y", ESC, ESC, ESC, "q")
    sheet = next(f for f in scr.frames if "made:" in f)
    assert "Passphrase  none — whoever reads the file uses the key" in sheet       # the sheet, whatever the width


def test_no_is_no_key_and_a_failure_records_nothing(home, keygen):
    scr = run("1", "2", "n", ENTER, ENTER, ENTER, ENTER, "n", ESC, ESC, "q")
    assert "argv" not in keygen and any("No key made." in f for f in scr.frames)
    keygen["code"], keygen["err"] = 1, "Saving key failed"
    scr = run("1", "2", "n", ENTER, ENTER, ENTER, ENTER, "y", ESC, ESC, "q")
    assert any("ssh-keygen ended with code 1 (Saving key failed)" in f for f in scr.frames)
    assert K.read_registry(home) == ({}, "absent")


def test_a_name_taken_is_refused_before_ssh_keygen(home, keygen):
    (home / ".ssh" / "id_ed25519").write_text(private(ed()))
    scr = run("1", "2", "n", ENTER, ENTER, "\x7f" * 30, *"id_ed25519", ENTER, ENTER, ESC, ESC, "q")
    assert "argv" not in keygen
    assert any("already exists in ~/.ssh: BOB never overwrites a key" in f for f in scr.frames)


@pytest.fixture
def terminal(monkeypatch, home):
    """What the sheet runs on the terminal (switch._as_root): each command
    kept, and its effect on ~/.ssh or the agent played as the tool would."""
    from bob.tui import switch
    state = {"ran": [], "agent": set(), "code": 0}

    def fake(stdscr, argv, runner=None, paused=None):
        state["ran"].append((argv, paused))
        if state["code"]:
            return state["code"], "boom"
        tool, rest = argv[0].rsplit("/", 1)[-1], argv[1:]
        path = argv[-1]
        if tool == "ssh-keygen" and rest[0] == "-c":
            comment = rest[rest.index("-C") + 1]
            open(path + ".pub", "w").write(pub(ed(), comment))
        elif tool == "ssh-keygen" and rest[0] == "-p":
            open(path, "w").write(private(ed(), state.get("new_cipher", b"aes256-ctr")))
        elif tool == "ssh-add" and rest[0] == "-d":
            state["agent"].discard(K.fingerprint(ed()))
        elif tool == "ssh-add":
            state["agent"].add(K.fingerprint(ed()))
        return 0, ""
    monkeypatch.setattr(switch, "_as_root", fake)
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(K, "agent_fingerprints", lambda: ("listed", set(state["agent"])))
    (home / ".ssh" / "k").write_text(private(ed()))
    (home / ".ssh" / "k").chmod(0o600)
    (home / ".ssh" / "k.pub").write_text(pub(ed(), "old"))
    return state


def test_c_changes_the_comment_through_ssh_keygen_and_reads_it_again(home, terminal):
    scr = run("1", "2", ENTER, "c", *"\x7f" * 3, *"new", ENTER, "y", ESC, ESC, ESC, "q")
    argv, paused = terminal["ran"][0]
    assert argv[1:4] == ["-c", "-C", "new"] and "asks here for the key's passphrase, if it has one" in paused
    assert any("Comment now: new" in f for f in scr.frames)


def test_p_changes_the_passphrase_and_says_what_it_reads_after(home, terminal):
    terminal["new_cipher"] = b"none"
    scr = run("1", "2", ENTER, "p", "y", ESC, ESC, ESC, "q")
    assert terminal["ran"][0][0][1:] == ["-p", "-f", str(home / ".ssh" / "k")]
    assert any("Read again: the key has no passphrase" in f for f in scr.frames)


def test_a_loads_for_the_time_chosen_then_unloads(home, terminal):
    scr = run("1", "2", ENTER, "a", "2", "y", "a", "y", ESC, ESC, ESC, "q")
    assert [argv[1:-1] for argv, _p in terminal["ran"]] == [["-t", "28800"], ["-d"]]
    assert any("Asked again: the key is loaded in the agent." in f for f in scr.frames)
    assert any("Asked again: the key is not in the agent." in f for f in scr.frames)


def test_a_without_an_agent_runs_nothing(home, terminal, monkeypatch):
    monkeypatch.setattr(K, "agent_fingerprints", lambda: ("no_socket", set()))
    scr = run("1", "2", ENTER, "a", ESC, ESC, ESC, "q")
    assert terminal["ran"] == [] and any("✖ The agent was not asked: no SSH_AUTH_SOCK" in f for f in scr.frames)


def test_a_command_refused_is_said_with_its_code(home, terminal):
    terminal["code"] = 1
    scr = run("1", "2", ENTER, "p", "y", ESC, ESC, ESC, "q")
    assert any("ssh-keygen ended with code 1 (boom)." in f for f in scr.frames)


def test_d_retires_after_its_own_confirmation(home, terminal):
    scr = run("1", "2", ENTER, "d", "n", ESC, ESC, ESC, "q")
    assert (home / ".ssh" / "k").exists() and any("Nothing moved." in f for f in scr.frames)
    scr = run("1", "2", ENTER, "d", "y", ESC, ESC, "q")
    assert not (home / ".ssh" / "k").exists()
    listing = next(f for f in scr.frames if "k retired: its files are in ~/.ssh/retired/" in f)
    assert "No key in ~/.ssh." in listing


def test_d_says_a_key_still_in_use(home, terminal):
    (home / ".ssh" / "config").write_text("Host x\n  IdentityFile ~/.ssh/k\n")
    scr = run("1", "2", ENTER, "d", "n", ESC, ESC, ESC, "q")
    assert any("Still in use here (see above). Retire k" in f for f in scr.frames)


def test_a_comment_ssh_keygen_did_not_write_is_not_said_written(home, terminal, monkeypatch):
    from bob.tui import switch
    monkeypatch.setattr(switch, "_as_root", lambda stdscr, argv, runner=None, paused=None: (0, ""))
    scr = run("1", "2", ENTER, "c", *"\x7f" * 3, *"new", ENTER, "y", ESC, ESC, ESC, "q")
    assert any("The comment read after ssh-keygen is not the one typed: old" in f for f in scr.frames)
    assert not any("Comment now: new" in f for f in scr.frames)


def test_an_old_pem_key_s_rewriting_is_asked_first(home, terminal):
    (home / ".ssh" / "k").write_text("-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n")
    (home / ".ssh" / "k.pub").write_text(pub(rsa(), "old"))
    scr = run("1", "2", ENTER, "c", *"\x7f" * 3, *"new", ENTER, "n", ESC, ESC, ESC, "q")
    assert any("old PEM format: ssh-keygen -c and -p rewrite it in OpenSSH's" in f for f in scr.frames)
    assert terminal["ran"] == []


@pytest.fixture
def allowed(home, monkeypatch):
    """~/.ssh/authorized_keys written through the real path (checked first,
    a copy kept); ssh-keygen -l replaced by its answer for a file of keys."""
    from bob import config_files as C
    from tests.test_v0450_config_screen import ran  # noqa: F401
    monkeypatch.setattr(C, "_run", lambda argv, *, err_only=False: (0, "\n".join(
        f"256 SHA256:x{i} c (ED25519)" for i, line in enumerate(open(argv[-1]).read().splitlines())
        if line.strip() and not line.startswith("#"))))
    monkeypatch.setattr(C, "_root", lambda: False)
    monkeypatch.setenv("HOME", str(home))                 # the copies kept: ~/.local/share/bob
    path = home / ".ssh" / "authorized_keys"
    path.write_text('from="192.0.2.0/24" ' + pub(ed(1), "laptop") + pub(ed(2), "phone"))
    return path


def test_3_lists_the_keys_allowed_and_enter_shows_one(home, allowed):
    (home / ".ssh" / "id_ed25519").write_text(private(ed(2)))
    scr = run("1", "3", ENTER, ESC, ESC, ESC, "q")
    assert "3  🚪 Keys allowed into this account — 2 key(s)" in scr.frames[1]
    listing = scr.frames[2]
    # v0.50.0 — in columns: the type padded to the longest, the owner after the longest comment.
    assert "1  🔒 Ed25519  laptop" in listing and "2    Ed25519  phone   (your id_ed25519)" in listing
    sheet = scr.frames[3]
    assert 'from="192.0.2.0/24"' in sheet and K.fingerprint(ed(1)) in sheet
    assert "Whose key it is, and where its private part is, is not known here." in sheet


def test_n_adds_a_key_after_its_confirmation(home, allowed):
    line = 'restrict ' + pub(ed(3), "ci").strip()
    scr = run("1", "3", "n", "G", ENTER, *line, ENTER, "y", ESC, ESC, "q")     # v0.50.0: last row, paste
    assert allowed.read_text().endswith(line + "\n")
    assert any(f"{K.fingerprint(ed(3))} added to ~/.ssh/authorized_keys, checked first." in f for f in scr.frames)


def test_d_removes_a_line_after_its_own_confirmation(home, allowed, monkeypatch):
    monkeypatch.delenv("SSH_CONNECTION", raising=False)
    run("1", "3", "d", "n", ESC, ESC, "q")
    assert "laptop" in allowed.read_text()
    scr = run("1", "3", "d", "y", "y", ESC, ESC, "q")
    assert allowed.read_text() == pub(ed(2), "phone")
    assert any("Line 1 (" in f and "removed, checked first." in f for f in scr.frames)


def test_removing_asks_a_second_time_ssh_session_or_not(home, allowed, monkeypatch):
    """v0.47.0 (external review) — SSH_CONNECTION is not kept by sudo's or
    doas's default environment: the second confirmation never depends on it."""
    monkeypatch.delenv("SSH_CONNECTION", raising=False)
    scr = run("1", "3", "d", "y", "n", ESC, ESC, "q")
    assert "laptop" in allowed.read_text()
    assert any("you will not get back in with it" in f for f in scr.frames)


def test_a_hard_linked_authorized_keys_is_not_split(home, allowed):
    import os
    os.link(allowed, home / ".ssh" / "other-name")
    scr = run("1", "3", "d", "y", "y", ESC, ESC, "q")
    assert "laptop" in allowed.read_text() and "laptop" in (home / ".ssh" / "other-name").read_text()
    assert any("has 2 names (hard links)" in f for f in scr.frames)


def test_a_file_changed_meanwhile_is_not_written(home, allowed):
    from bob import config_files as C
    from tests.test_v0450_config_screen import t
    f = next(f for f in C.files("ssh") if f.role == "own_keys" and f.path.name == "authorized_keys")
    before = allowed.read_bytes()
    allowed.write_text(before.decode() + pub(ed(5), "added meanwhile"))
    out = C.write_own(f, before, before + pub(ed(3)).encode(), t)
    assert out.kind == "changed" and "added meanwhile" in allowed.read_text() and "AwMD" not in allowed.read_text()


def test_what_the_write_says_goes_to_the_status(home, allowed, monkeypatch):
    from bob import journals
    monkeypatch.setattr(journals, "_write", lambda channel, kind, say, **data: (say or journals._say)("  journal X not written"))
    scr = run("1", "3", "d", "y", "y", ESC, ESC, "q")
    assert any("removed, checked first." in f and "journal X not written" in f for f in scr.frames)


def test_n_declined_writes_nothing(home, allowed):
    before = allowed.read_text()
    scr = run("1", "3", "n", "G", ENTER, *pub(ed(3), "ci").strip(), ENTER, "n", ESC, ESC, "q")
    assert allowed.read_text() == before and any("Nothing written." in f for f in scr.frames)


def test_4_lists_the_host_s_keys_not_edited_but_deletable(home, tmp_path, monkeypatch):
    etc = tmp_path / "etc-ssh"
    etc.mkdir()
    (etc / "ssh_host_ed25519_key.pub").write_text(pub(ed(), "root@box"))
    monkeypatch.setattr(K, "HOST_DIR", etc)
    scr = run("1", "4", ENTER, ESC, ESC, ESC, "q")
    assert "4  🖥 This host's keys — 1 key(s)" in scr.frames[1]
    assert "ssh_host_ed25519_key" in scr.frames[2] and "Changing them needs root: not offered here." in scr.frames[2]
    legend = scr.frames[2].splitlines()[-1]
    # v0.58.0 (user) — deletion is offered (d), the content is still never edited (no e) here.
    assert "d delete key" in legend and "e edit" not in legend and K.fingerprint(ed()) in scr.frames[3]


# --- found with B-069: a long context was cut; a journal not written went unsaid ----------------

def test_a_confirmation_longer_than_the_screen_is_wrapped_not_cut():
    from bob.tui import _chrome
    question = "Run ssh-keygen -t ed25519 -C 'a long comment — alice@a-machine-name — 2026-12-04' -f ~/.ssh/id_x?"
    rows = _chrome.context_rows("  " + _chrome.confirm_text(lambda k, **v: "Press y to confirm, any other key "
                                                           "to cancel.", question), 60)
    assert len(rows) > 1 and all(len(r) <= 59 for r in rows)
    flat = " ".join(" ".join(rows).split())
    assert question in flat and flat.endswith("any other key to cancel.")


def test_the_wrapped_confirmation_reaches_the_screen(home, keygen):
    from tests.test_v0450_masters_screen import _Screen as S
    class Narrow(S):
        def getmaxyx(self):
            return (30, 60)
    from bob.tui import config as screen
    from tests.test_v0450_config_screen import t
    scr = Narrow(keys("1", "2", "n", ENTER, *"a purpose long enough", ENTER, ENTER, ENTER, "n", ESC, ESC, "q"))
    assert screen.run(scr, None, t) == 0
    confirm = next(f for f in scr.frames if "Run ssh-keygen" in f)
    flat = " ".join(confirm.split())
    assert "-f ~/.ssh/id_ed25519_a_purpose_long_enough?" in flat and "any other key" in flat


def test_a_journal_not_written_ends_the_status_of_a_file_written(monkeypatch):
    from bob.tui import config as screen
    from tests.test_v0450_config_screen import t

    class Out:
        kind, copy, lines = "written", "", []

    class F:
        tool, path, kind = "bashrc", "/x/.bashrc", "bash"
    monkeypatch.setattr("bob.config_files.reload_command", lambda tool: (None, ""))
    status = screen._after(None, None, t, F, Out, ["  journal X not written"])
    assert status.startswith("✔") and status.endswith("journal X not written")


def test_a_journal_not_written_ends_the_status_of_a_setting(monkeypatch):
    from bob.tui import config as screen
    from tests.test_v0450_config_screen import t

    def call(say):
        say("  journal X not written")
        return "Path set."
    assert screen._do(call, t) == "✔ Path set. journal X not written"


def test_a_key_made_then_retired_from_its_sheet_leaves_the_list(home, keygen):
    """Found on the real Alpine (4 December 2026): the list was not read
    again after the sheet a new key opens on, and showed the key retired."""
    scr = run("1", "2", "n", ENTER, ENTER, ENTER, ENTER, "y", "d", "y", ESC, ESC, "q")
    listing = next(f for f in scr.frames if "retired: its files are in" in f)
    assert "No key in ~/.ssh." in listing


def test_a_sheet_s_long_lines_are_wrapped_not_cut(home, tmp_path, monkeypatch):
    """Found on the real Alpine (4 December 2026): a host key's sheet cut its
    sentence at the screen's edge."""
    from tests.test_v0450_masters_screen import _Screen as S
    from bob.tui import config as screen
    from tests.test_v0450_config_screen import t

    class Narrow(S):
        def getmaxyx(self):
            return (40, 70)
    etc = tmp_path / "etc-ssh"
    etc.mkdir()
    (etc / "ssh_host_ed25519_key.pub").write_text(pub(ed(), "root@box"))
    monkeypatch.setattr(K, "HOST_DIR", etc)
    (home / ".ssh" / "k").write_text(private(ed()))
    scr = Narrow(keys("1", "4", ENTER, ESC, ESC, "2", ENTER, ESC, ESC, ESC, "q"))
    assert screen.run(scr, None, t) == 0
    host = " ".join(next(f for f in scr.frames if "known_hosts" in f).split())
    assert "every client that kept the former one warns." in host
    sheet = " ".join(next(f for f in scr.frames if "Not measured: the servers" in f).split())
    assert "and when it was last used." in sheet


# ── v0.47.0, the external review's points ────────────────────────────────────

def test_a_confirmation_that_does_not_fit_is_refused_never_cut(home, keygen):
    """Past six rows a question ended in "…": what is confirmed would not be
    read whole. Refused; the 'y' pressed then confirms nothing."""
    from tests.test_v0450_masters_screen import _Screen as S
    from bob.tui import _chrome
    from bob.tui import config as screen
    from tests.test_v0450_config_screen import t

    class Narrow(S):
        def getmaxyx(self):
            return (30, 32)
    scr = Narrow(keys("1", "2", "n", ENTER, *"a purpose long enough to spill the question", ENTER, ENTER, ENTER,
                      "y", ESC, ESC, "q"))
    assert screen.run(scr, None, t) == 0
    assert "argv" not in keygen
    assert any("does not fit on this screen whole: nothing done" in " ".join(f.split()) for f in scr.frames)
    assert _chrome.fits("  short", 40, 30) and not _chrome.fits("x " * 200, 40, 30)
    assert not _chrome.fits("x " * 30, 40, 4)                      # three rows on a screen of four


def test_retiring_a_key_where_its_use_was_not_all_read_says_so(home, terminal):
    (home / ".ssh" / "config").write_text("Host x\n  IdentityFile ~/.ssh/%h\n")
    scr = run("1", "2", ENTER, "d", "n", ESC, ESC, ESC, "q")
    assert any("Where it is named was not all read (see above). Retire k" in f for f in scr.frames)


def test_retiring_a_key_of_a_default_name_says_it_is_in_use(home, terminal):
    (home / ".ssh" / "k").rename(home / ".ssh" / "id_ed25519")
    (home / ".ssh" / "k.pub").rename(home / ".ssh" / "id_ed25519.pub")
    scr = run("1", "2", ENTER, "d", "n", ESC, ESC, ESC, "q")
    flat = [" ".join(f.split()) for f in scr.frames]
    assert any("Still in use here (see above). Retire id_ed25519" in f for f in flat)
    assert any("nothing revoked (a server that allows it still does)" in f for f in flat)


def _copies(home):
    folder = home / ".ssh" / "retired"
    return sorted(p.name for p in folder.rglob("*.before-*")) if folder.exists() else []


def test_a_copy_is_kept_while_ssh_keygen_rewrites_and_dropped_once_read_whole(home, terminal, monkeypatch):
    """ssh-keygen -c and -p rewrite the key in place (O_TRUNC, measured with
    OpenSSH 9.6): the files are copied first, the copy dropped once the key
    reads back whole."""
    from bob.tui import switch
    seen = {}
    real = switch._as_root

    def spy(stdscr, argv, runner=None, paused=None):
        seen["during"] = _copies(home)
        return real(stdscr, argv, runner, paused)
    monkeypatch.setattr(switch, "_as_root", spy)
    run("1", "2", ENTER, "p", "y", ESC, ESC, ESC, "q")
    assert seen["during"] and all(".before-passphrase-" in n for n in seen["during"])
    assert _copies(home) == []


def test_a_key_ssh_keygen_left_unreadable_keeps_its_copy_and_says_where(home, terminal, monkeypatch):
    from bob.tui import switch

    def broken(stdscr, argv, runner=None, paused=None):
        open(argv[-1], "w").write("-----BEGIN OPENSSH PRIVATE KEY-----\ncut\n")
        return 0, ""
    monkeypatch.setattr(switch, "_as_root", broken)
    before = (home / ".ssh" / "k").read_text()
    scr = run("1", "2", ENTER, "p", "y", ESC, ESC, ESC, "q")
    kept = [p for p in (home / ".ssh" / "retired").rglob("k.before-passphrase-*")]
    assert len(kept) == 1 and kept[0].read_text() == before and oct(kept[0].stat().st_mode)[-3:] == "600"
    inner = K.private_public(kept[0].read_bytes())[0]            # the copy holds the key: it can be put back
    assert inner is not None and K.fingerprint(inner) == K.fingerprint(ed())
    assert any("A copy of the key as it was is kept in ~/.ssh/retired/" in f for f in scr.frames)


def test_a_failed_ssh_keygen_that_changed_nothing_leaves_no_copy(home, terminal):
    terminal["code"] = 1
    run("1", "2", ENTER, "c", *"\x7f" * 3, *"new", ENTER, "y", ESC, ESC, ESC, "q")
    assert _copies(home) == []


def test_an_old_pem_key_is_asked_first_before_a_passphrase_change_too(home, terminal):
    (home / ".ssh" / "k").write_text("-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n")
    (home / ".ssh" / "k.pub").write_text(pub(rsa(), "old"))
    scr = run("1", "2", ENTER, "p", "n", ESC, ESC, ESC, "q")
    assert terminal["ran"] == [] and any("ssh-keygen -c and -p rewrite it" in f for f in scr.frames)


def test_a_key_made_whose_register_cannot_be_written_is_said_made_not_recorded(home, keygen):
    """External review, 4 December 2026: the key stays, and the status says
    BOB's register did not take it."""
    reg = home / ".config" / "bob" / "ssh_keys.json"
    reg.parent.mkdir(parents=True, exist_ok=True)
    reg.write_text("{not json")
    scr = run("1", "2", "n", ENTER, ENTER, ENTER, ENTER, "y", ESC, ESC, ESC, "q")
    assert (home / ".ssh" / "id_ed25519").exists() and reg.read_text() == "{not json"
    assert any("made, but not written to BOB's register: the register (~/.config/bob/ssh_keys.json) is not valid"
               in " ".join(f.split()) for f in scr.frames)


def test_retiring_a_key_loaded_in_the_agent_says_it_stays_usable_there(home, terminal):
    """External review n° 2: moving the files does not unload the key."""
    terminal["agent"].add(K.fingerprint(ed()))
    scr = run("1", "2", ENTER, "d", "n", ESC, ESC, ESC, "q")
    flat = [" ".join(f.split()) for f in scr.frames]
    assert any("It is loaded in the agent, where it stays usable after its files move: a on its sheet unloads it"
               in f for f in flat)
    assert (home / ".ssh" / "k").exists()
