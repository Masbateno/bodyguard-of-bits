"""v0.50.0 (B-047) — the secret notepad through pass.

Decided with the user (6 and 11 December 2026): an attribute ``secret`` (every
master holds it); each account declares its own key (``--team key``); no key,
no access; a row "🔐 The secret notepad (pass)" first in the notepads list;
an editor BOB did not measure is refused, the reason said; the recipients are
signed by a master (PASSWORD_STORE_SIGNING_KEY), so only a master re-encrypts.

Measured in containers, Debian 13 (pass 1.7.4, gpg 2.4.7) and Mint 22.3 (vim
9.1, nano 7.2) — bob/secret.py's docstring. The packets read below are a real
entry pass wrote there, for two throwaway keys made in that container.

The host's accounts, gpg, pass, the editor, the terminal and root are seams:
nothing reads or touches the host's. The fake screens RAISE when their keys
run out — never a default key.
"""

from __future__ import annotations

import os
import sys
from types import SimpleNamespace

import pytest

from bob import _collector as C
from bob import i18n, journals, team
from bob import secret as S
from bob import team_journal as TJ
from bob.team import Declaration
from bob.tui import _keys
from bob.tui import secret as TS
from tests.test_v0450_notepads import _Curses, _Screen
from tests.test_v0460_team_screens_split import _Wire

ENTER, ESC, DOWN = 10, 27, _Curses.KEY_DOWN
FA = "A" * 40                                   # alice's fingerprint
FM = "B" * 40                                   # the master's
FC = "C" * 64                                   # carl's (a version 5 key)

#: An entry pass 1.7.4 wrote in a container (B-047 measurement, 11 December
#: 2026), encrypted for two throwaway keys made there: its first 248 bytes.
REAL_ENTRY = bytes.fromhex(
    "845e036b333dd0171290111201074056f6736a44216e1390085fda349758d132b5083d97cb9dcd3450dec8e79fe6"
    "2930810ac3072dd10384be3c22c5347c3f41bf49d080425467435587342407e427187bd6fb095444c2c337802639"
    "d94b02a9845e0303d6c0c67e0aeb2b12010740c21b8db361aaac9588c66a7ffd0a36e96b713d9e2e8e446bc704af"
    "b31985a01b30284f27154d3432024392a021743c7ab8bdc6fe74b7a7e6c61a8be079ab6aa4271ee7613f81e21b4e"
    "ffa7771e72962cc2d23601a9d8db1bec782c7adc6af481a743fb355b2a77a414c0c0a478341bea40285d6aaab37e"
    "309e6e7c3acd71a7c5d0ab7c7f2702f3658c")
REAL_IDS = ["6B333DD017129011", "03D6C0C67E0AEB2B"]


@pytest.fixture(autouse=True)
def _english(monkeypatch):
    before = i18n.current_lang()
    i18n.init("en")
    monkeypatch.setitem(sys.modules, "curses", _Curses)
    monkeypatch.setattr(team, "_actor", lambda: "alice")
    yield
    i18n.init(before)


def t(key, **kw):
    return i18n.t(key, **kw)


def _decl(**keys) -> Declaration:
    d = Declaration(master="master", members={"alice": ["note", "secret"], "bob2": ["note"],
                                              "carl": ["secret"]})
    d.keys.update(keys)
    return d


# --- the declaration ------------------------------------------------------------------------

def test_a_key_line_is_read_and_written_back():
    text = "master: master\nalice: note, secret\nkey alice: " + FA.lower() + "\n"
    decl = team.parse(text)
    assert decl.keys == {"alice": FA} and not decl.unread_lines
    assert "key alice: " + FA + "\n" in team.render(decl)
    assert team.parse(team.render(decl)).keys == {"alice": FA}


@pytest.mark.parametrize("line", ["key alice: ABCDEF12", "key alice: " + "G" * 40, "key alice: " + FA + "0"])
def test_a_key_line_that_is_not_a_fingerprint_is_unread(line):
    decl = team.parse("master: master\n" + line + "\n")
    assert decl.keys == {} and decl.unread_lines == [line]


def test_a_second_key_for_the_same_account_is_unread():
    decl = team.parse(f"master: master\nkey alice: {FA}\nkey alice: {FM}\n")
    assert decl.keys == {"alice": FA} and decl.unread_lines == [f"key alice: {FM}"]


def test_secret_is_an_attribute_a_member_is_given():
    assert team.SECRET in team.ATTRIBUTES and t("team_tui.attr.secret") != "team_tui.attr.secret"


def test_holders_are_the_masters_and_the_members_given_secret():
    decl = _decl(alice=FA, bob2=FM)
    assert S.holders(decl) == ["alice", "carl", "master"]
    assert S.recipients(decl) == {"alice": FA}             # bob2's key: not a holder
    assert S.without_key(decl) == ["carl", "master"]
    assert S.signers(decl) == []
    decl.keys["master"] = FM
    assert S.signers(decl) == [FM]


# --- --team key -----------------------------------------------------------------------------

@pytest.fixture
def declared(monkeypatch):
    monkeypatch.setattr(team, "_account_exists", lambda name: True)
    decl = _decl()
    TJ.append("team", op="init", account="master", attributes=[], digest=team.write(decl))
    return decl


def test_an_account_declares_its_own_key(declared):
    lines = team.command(["key", FA.lower()], t)
    assert team.load().keys == {"alice": FA}
    assert FA in lines[0] and "re-encrypts" in lines[0]
    event = [e.data for e in TJ.load().events if e.kind == "team"][-1]
    assert (event["op"], event["account"], event["value"]) == ("key", "alice", FA)


def test_none_withdraws_it(declared):
    team.command(["key", FA], t)
    lines = team.command(["key", "none"], t)
    assert team.load().keys == {} and "withdrawn" in lines[0]


def test_none_without_a_key_is_refused(declared):
    with pytest.raises(team.TeamError) as exc:
        team.command(["key", "none"], t)
    assert exc.value.key == "no_key"


@pytest.mark.parametrize("value", ["ABCDEF1234567890", "--recipient", FA + "AA"])
def test_a_value_that_is_not_a_fingerprint_is_refused(declared, value):
    with pytest.raises(team.TeamError) as exc:
        team.command(["key", value], t)
    assert exc.value.key == "bad_fingerprint" and team.load().keys == {}


def test_an_account_out_of_the_team_declares_no_key(declared, monkeypatch):
    monkeypatch.setattr(team, "_actor", lambda: "eve")
    with pytest.raises(team.TeamError) as exc:
        team.command(["key", FA], t)
    assert exc.value.key == "not_member"


def test_without_a_login_no_key_is_declared(declared, monkeypatch):
    monkeypatch.setattr(team, "_actor", lambda: None)
    with pytest.raises(team.TeamError) as exc:
        team.command(["key", FA], t)
    assert exc.value.key == "no_login"


def test_the_key_says_only_one_word(declared):
    with pytest.raises(team.TeamError) as exc:
        team.command(["key", "carl", FC], t)
    assert exc.value.key == "usage"


def test_the_usage_names_key():
    assert "--team key" in t("team.err.usage")


@pytest.mark.parametrize("value, word", [(FA, "key " + FA), ("none", "key withdrawn")])
def test_the_journal_says_the_fingerprint_or_its_withdrawal(value, word):
    TJ.append("team", op="key", account="alice", attributes=[], value=value)
    lines, _code = journals.journal_lines("team", t)
    assert any(word in ln and "alice" in ln for ln in lines), lines


# --- names, editors, the environment, the commands -----------------------------------------

@pytest.mark.parametrize("name", ["db", "srv/db", "web/mail@example.invalid", "a.b_c-d+e"])
def test_an_entry_name_pass_takes(name):
    assert S.valid_entry(name)


@pytest.mark.parametrize("name", ["", "-x", "../x", "a/../b", "/abs", "a b", "a;b", ".hidden", "a/", "x" * 201,
                                  "a\nb", "é"])
def test_an_entry_name_bob_does_not_pass_on(name):
    assert not S.valid_entry(name)


@pytest.mark.parametrize("chosen, real, expected", [
    ("vim", "/usr/bin/vim.basic", ["/usr/bin/vim.basic", "-i", "NONE", "-n"]),
    ("editor", "/usr/bin/vim.basic", ["/usr/bin/vim.basic", "-i", "NONE", "-n"]),
    ("nano", "/usr/bin/nano", ["/usr/bin/nano", "-I"]),
    ("emacs", "/usr/bin/emacs", None),
    ("vim.tiny", "/usr/bin/vim.tiny", None),
])
def test_the_editor_is_one_bob_measured_or_refused(monkeypatch, chosen, real, expected):
    monkeypatch.delenv("VISUAL", raising=False)
    monkeypatch.setenv("EDITOR", chosen)
    monkeypatch.setattr(S.shutil, "which", lambda w: "/usr/bin/" + w)
    monkeypatch.setattr(S.os.path, "realpath", lambda p: real)
    assert S.editor() == (os.path.basename(real), expected)


def test_visual_comes_before_editor_and_editor_is_the_last_resort(monkeypatch):
    seen = []
    monkeypatch.setattr(S.shutil, "which", lambda w: seen.append(w))
    monkeypatch.setenv("VISUAL", "nano")
    monkeypatch.setenv("EDITOR", "vim")
    assert S.editor() == ("nano", None) and seen == ["nano"]
    monkeypatch.delenv("VISUAL")
    monkeypatch.delenv("EDITOR")
    assert S.editor() == ("editor", None) and seen[-1] == "editor"


def test_every_pass_gets_the_store_its_keyring_and_the_signers():
    decl = _decl(alice=FA, master=FM)
    env = S.env(decl, ["/usr/bin/nano", "-I"], "/dev/pts/3")
    assert env["PASSWORD_STORE_DIR"] == str(S.DIR)
    assert env["PASSWORD_STORE_GPG_OPTS"] == f"--keyring {S.DIR / S.KEYRING} --trust-model always"
    assert env["PASSWORD_STORE_SIGNING_KEY"] == FM
    assert env["EDITOR"] == "/usr/bin/nano -I" and env["GPG_TTY"] == "/dev/pts/3"
    assert "EDITOR" not in S.env(decl) and "GPG_TTY" not in S.env(decl)


def test_the_commands():
    decl = _decl(alice=FA, carl=FC)
    assert S.argv("show", decl, "db") == ["pass", "show", "db"]
    assert S.argv("edit", decl, "db") == S.argv("new", decl, "db") == ["pass", "edit", "db"]
    assert S.argv("delete", decl, "db") == ["pass", "rm", "-f", "db"]
    assert S.argv("reencrypt", decl) == ["pass", "init", FA, FC]


@pytest.mark.parametrize("action, entry, key", [("show", "-x", "bad_entry"), ("delete", "../db", "bad_entry"),
                                                ("grep", "db", "bad_action")])
def test_a_command_bob_does_not_run(action, entry, key):
    with pytest.raises(S.SecretError) as exc:
        S.argv(action, _decl(alice=FA), entry)
    assert exc.value.key == key


def test_no_reencryption_without_a_declared_key():
    with pytest.raises(S.SecretError) as exc:
        S.argv("reencrypt", _decl())
    assert exc.value.key == "no_recipient"


# --- what an entry is encrypted for (nothing decrypted) ------------------------------------

def test_the_key_ids_of_a_real_entry():
    assert S.pkesk_keyids(REAL_ENTRY) == REAL_IDS


@pytest.mark.parametrize("data", [b"", b"plain text", REAL_ENTRY[:5], b"\x8c\x0d" + b"\0" * 13])
def test_what_is_not_an_encrypted_entry_reads_none(data):
    assert S.pkesk_keyids(data) is None


COLONS = "\n".join([
    "pub:-:255:22:8929E4468F7BB537:1796999806:::-:::scESC:::::ed25519:::0:",
    "fpr:::::::::6C584B2FC5D7944BC14AFBD08929E4468F7BB537:",
    "uid:-::::1796999806::0::ana <ana@example.invalid>::::::::::0:",
    "sub:-:255:18:03D6C0C67E0AEB2B:1796999806::::::e:::::cv25519::",
    "fpr:::::::::8CE226970474FDEA531F54A703D6C0C67E0AEB2B:",
    "pub:u:255:22:EE12A5E763AD70B6:1796999806:::u:::scESC:::::ed25519:::0:",
    "fpr:::::::::09D22F3EE1829B5BB6CCF426EE12A5E763AD70B6:",
    "sub:u:255:18:6B333DD017129011:1796999806::::::e:::::cv25519::",
    "fpr:::::::::283601AE4A48883B280F3EAA6B333DD017129011:",
    "sub:u:255:22:1111111111111111:1796999806::::::s:::::ed25519::",
    "fpr:::::::::0000000000000000000000001111111111111111:", ""])


def test_the_keyring_gives_each_key_the_ids_that_encrypt():
    seen = []

    def run(argv, **kw):
        seen.append(argv)
        return SimpleNamespace(stdout=COLONS.encode(), returncode=0)
    keys = S.key_ids(run)
    assert keys == {"6C584B2FC5D7944BC14AFBD08929E4468F7BB537": {"03D6C0C67E0AEB2B"},
                    "09D22F3EE1829B5BB6CCF426EE12A5E763AD70B6": {"6B333DD017129011"}}
    assert seen[0][-4:] == ["--no-default-keyring", "--keyring", str(S.DIR / S.KEYRING), "--list-keys"]


def test_without_gpg_the_keyring_is_empty():
    def run(argv, **kw):
        raise FileNotFoundError("gpg")
    assert S.key_ids(run) == {}


def test_for_whom():
    fa, fc = "6C584B2FC5D7944BC14AFBD08929E4468F7BB537", "09D22F3EE1829B5BB6CCF426EE12A5E763AD70B6"
    keys = {fa: {"03D6C0C67E0AEB2B"}, fc: {"6B333DD017129011"}}
    decl = _decl(alice=fa, carl=fc)
    assert S.for_whom(S.Entry("db", REAL_IDS), decl, keys) == (["alice", "carl"], [], False)
    assert S.for_whom(S.Entry("db", ["03D6C0C67E0AEB2B"]), decl, keys) == (["alice"], ["carl"], False)
    assert S.for_whom(S.Entry("db", ["03D6C0C67E0AEB2B", "DEADBEEFDEADBEEF"]), decl, keys)[2] is True
    assert S.for_whom(S.Entry("db", None), decl, keys) == ([], ["alice", "carl"], False)


@pytest.fixture
def store(tmp_path, monkeypatch):
    d = tmp_path / "secret"
    monkeypatch.setattr(S, "DIR", d)
    return d


def test_the_store_as_this_account_reads_it(store):
    (store / "srv").mkdir(parents=True)
    (store / ".git").mkdir()
    (store / ".gpg-id").write_text(FA.lower() + "\n" + FC + "\n")
    (store / ".gpg-id.sig").write_bytes(b"sig")
    (store / "srv" / "db.gpg").write_bytes(REAL_ENTRY)
    (store / "web.gpg").write_bytes(b"not one")
    (store / ".git" / "x.gpg").write_bytes(REAL_ENTRY)
    (store / "notes.txt").write_text("x")
    os.symlink(store / "srv" / "db.gpg", store / "link.gpg")
    st = S.look()
    assert st.exists and st.readable and st.signed and st.gpg_id == [FA, FC]
    assert [(e.name, e.keyids) for e in st.entries] == [("link", None), ("web", None), ("srv/db", REAL_IDS)]


def test_an_absent_store(store):
    st = S.look()
    assert not st.exists and not st.readable and st.entries == []


def test_past_the_ceiling_the_store_says_more(store, monkeypatch):
    store.mkdir()
    for i in range(4):
        (store / f"e{i}.gpg").write_bytes(b"")
    monkeypatch.setattr(S, "MAX_ENTRIES", 3)
    st = S.look()
    assert len(st.entries) == 3 and st.more


# --- root's side: the folder and its ACLs ---------------------------------------------------

@pytest.fixture
def rooted(store, monkeypatch):
    from bob import notepads as N
    monkeypatch.setattr(S.os, "geteuid", lambda: 0)
    monkeypatch.setattr(S, "_ROOT_UID", os.getuid())
    monkeypatch.setattr(S.os, "chown", lambda *a, **k: None)
    monkeypatch.setattr(S, "_ids", {"master": 50001, "alice": 50002, "carl": 50004}.get)
    probe = store.parent / "probe"
    probe.write_text("")
    try:
        os.setxattr(probe, N._XATTR, N.Acl(users={50009: 4}).encode())
    except OSError as exc:  # pragma: no cover — a file system without ACLs
        pytest.skip(f"no POSIX ACLs here: {exc}")
    return store


class _Log:
    def __init__(self):
        self.events = []

    def __call__(self, kind, **data):
        self.events.append((kind, data))


def test_root_makes_the_store_open_to_the_holders(rooted):
    from bob import notepads as N
    log = _Log()
    said = S.sync(_decl(), t, log)
    assert "made" in said and "alice, carl, master" in said
    assert rooted.stat().st_mode & 0o777 == 0o770
    acl = N.decode(os.getxattr(rooted, N._XATTR))
    assert acl.users == {50001: 7, 50002: 7, 50004: 7} and acl.other == 0
    assert N.decode(os.getxattr(rooted, S._DEFAULT)).users == acl.users
    assert log.events == [("secret", {"action": "sync", "entry": "", "rc": 0,
                                      "accounts": ["alice", "carl", "master"], "objects": 1})]


def test_what_is_in_it_follows_the_holders(rooted):
    from bob import notepads as N
    S.sync(_decl(), t, _Log())
    (rooted / "srv").mkdir()
    (rooted / "srv" / "db.gpg").write_bytes(b"x")
    os.symlink("/etc/shadow", rooted / "link.gpg")
    decl = _decl()
    decl.members["carl"] = []
    said = S.sync(decl, t, _Log())
    assert "alice, master" in said
    assert N.decode(os.getxattr(rooted / "srv" / "db.gpg", N._XATTR)).users == {50001: 6, 50002: 6}
    assert N.decode(os.getxattr(rooted / "srv", S._DEFAULT)).users == {50001: 7, 50002: 7}
    assert os.readlink(rooted / "link.gpg") == "/etc/shadow"


def test_a_store_open_to_all_is_left(rooted):
    rooted.mkdir(mode=0o777)
    os.chmod(rooted, 0o777)
    with pytest.raises(S.SecretError) as exc:
        S.sync(_decl(), t, _Log())
    assert exc.value.key == "dir_not_roots"


def test_only_root_makes_the_store(store, monkeypatch):
    monkeypatch.setattr(S.os, "geteuid", lambda: 1000)
    with pytest.raises(S.SecretError) as exc:
        S.sync(_decl(), t, _Log())
    assert exc.value.key == "needs_root" and not store.exists()


def test_a_grant_opens_the_store_to_the_new_holder(declared, monkeypatch, store):
    store.mkdir()
    seen = []
    monkeypatch.setattr(S, "sync", lambda decl, t, record: seen.append(S.holders(decl)) or "synced")
    team.command(["grant", "bob2", "secret"], t)
    assert seen == [["alice", "bob2", "carl", "master"]]


def test_without_a_store_a_grant_touches_nothing(declared, monkeypatch, store):
    monkeypatch.setattr(S, "sync", lambda *a: pytest.fail("synced"))
    team.command(["grant", "bob2", "secret"], t)


def test_a_store_that_cannot_follow_is_said_not_raised(monkeypatch, store):
    store.mkdir()

    def fails(*a):
        raise S.SecretError("dir_not_roots", path=str(store))
    monkeypatch.setattr(S, "sync", fails)
    said = []
    team._sync_secret(_decl(), t, said.append)
    assert "could not follow the team" in said[0] and str(store) in said[0]


# --- what root writes to the journal --------------------------------------------------------

def _events():
    return [e.data for e in TJ.load().events if e.kind == "secret"]


def test_root_writes_what_a_screen_ran_never_a_secret():
    assert _Wire().dialog("secret.ran", {"action": "show", "entry": "srv/db", "code": 0}, None,
                          lambda s: None) is True
    assert [{k: e[k] for k in ("action", "entry", "rc")} for e in _events()] == [
        {"action": "show", "entry": "srv/db", "rc": 0}]
    assert "hunter2" not in TJ.path().read_text()


@pytest.mark.parametrize("kwargs", [
    {"action": "grep", "entry": "db", "code": 0},
    {"action": "show", "entry": "../db", "code": 0},
    {"action": "show", "entry": "db", "code": "0"},
    {"action": "show", "entry": ["db"], "code": 0},
    {"action": "show", "entry": "db", "code": 0, "secret": "hunter2"},
])
def test_root_refuses_what_is_not_an_action_bob_runs(kwargs):
    reply = C.answer("secret.ran", {**kwargs, "answers": [], "lang": "en", "terminal": False})
    assert reply[:2] == ("err", "Refused"), reply


def test_the_store_is_made_by_root_for_a_master_only(store):
    decl = _decl()
    TJ.append("team", op="init", account="master", attributes=[], digest=team.write(decl))
    reply = C.answer("secret.sync", {"answers": [], "lang": "en", "terminal": False})
    assert reply[0] in ("err", "raise") and not S.DIR.exists()


@pytest.mark.parametrize("lang, action, words", [
    ("en", "delete", ("secret notepad", "deleted", "srv/db", "code 0")),
    ("fr", "edit", ("bloc-notes secret", "modifiée", "srv/db", "code 0")),
])
def test_the_journal_line(lang, action, words):
    before = i18n.current_lang()
    i18n.init(lang)
    try:
        TJ.append("secret", action=action, entry="srv/db", rc=0)
        lines, _code = journals.journal_lines("team", i18n.t)
    finally:
        i18n.init(before)
    line = next(ln for ln in lines if "srv/db" in ln)
    assert all(w in line for w in words), line


def test_the_journal_line_of_the_opening():
    TJ.append("secret", action="sync", entry="", rc=0, accounts=["alice", "master"], objects=3)
    lines, _code = journals.journal_lines("team", t)
    assert any("opened to" in ln and " — alice, master" in ln and "3 objects" in ln for ln in lines), lines


# --- the screen -----------------------------------------------------------------------------

def test_pass_is_run_as_the_person_through_sudo_bob():
    decl = _decl(alice=FA)
    st = S.Store(exists=True, readable=True)
    assert TS.refusal(t, decl, "alice", st, "/usr/bin/pass", 0, True) == t("secret.not_as_root")
    assert TS.refusal(t, decl, "alice", st, "/usr/bin/pass", 1000, False).startswith(t("secret.needs_journal"))
    assert TS.refusal(t, decl, "alice", st, None, 1000, True) == t("secret.cannot_run")
    assert TS.refusal(t, decl, "bob2", st, "/usr/bin/pass", 1000, True) == t("secret.cannot_run")
    assert TS.refusal(t, decl, "carl", st, "/usr/bin/pass", 1000, True) == t("secret.cannot_run")
    assert TS.refusal(t, decl, "alice", S.Store(exists=True), "/usr/bin/pass", 1000, True) == t("secret.cannot_run")
    assert TS.refusal(t, decl, "alice", st, "/usr/bin/pass", 1000, True) == ""


def _info(decl, me="alice", st=None, editor=("nano", ["/usr/bin/nano", "-I"]), tool="/usr/bin/pass", shm=True,
          in_keyring=True):
    st = st or S.Store(exists=True, readable=True, gpg_id=list(S.recipients(decl).values()), signed=True)
    from bob import _names
    return "\n".join(_names.plain(line) for line, _k in TS.info_lines(t, decl, me, st, editor, tool, shm, in_keyring))


def test_what_the_screen_says_first(monkeypatch):
    monkeypatch.setattr("bob.checks._run.install_command", lambda *a, **k: "apt install pass")
    decl = _decl(alice=FA, master=FM)
    text = _info(decl)
    assert "Your key: " + FA in text and "Holders without a key, for whom nothing is encrypted: carl" in text
    assert "encrypted for the 2 declared key(s); its recipients are signed by: master" in text
    assert "Editor: /usr/bin/nano -I" in text and "entry names are in clear" in text
    assert "pass is not installed: apt install pass" in _info(decl, tool=None)
    assert "carl does not hold" not in _info(decl) and "bob2 does not hold" in _info(decl, me="bob2")
    assert "You have declared no key" in _info(decl, me="carl")
    assert "not in the store's keyring" in _info(decl, in_keyring=False)
    assert "not one BOB measured" in _info(decl, editor=("emacs", None))
    assert "/dev/shm cannot be written" in _info(decl, shm=False)


def test_the_tool_is_marked_as_a_tool_and_its_command_in_violet(monkeypatch):
    """The user, 11 December 2026: "pass" set apart, the command in violet."""
    from bob import _names
    monkeypatch.setattr("bob.checks._run.install_command", lambda *a, **k: "sudo apt install -y pass")
    line = TS.info_lines(t, _decl(), "alice", S.Store(), ("nano", ["/usr/bin/nano", "-I"]), None, True, False)[0][0]
    assert _names.tool("pass") in line and _names.tone("sudo apt install -y pass", "verbatim") in line


def test_a_key_is_named_with_its_action_never_alone():
    """The user, 11 December 2026: "qu'est ce que m ?" — a key in a sentence
    is named with what it does."""
    for key in ("no_key", "key_not_in_store", "recipients_differ", "not_signed", "not_initialised",
                "editor_refused", "no_shm", "empty"):
        text = t(f"secret.{key}", fingerprint=FA, have=1, want=2, editor="x", path="/dev/shm")
        assert any(f"the key{s} {k} (" in text.lower() for k in "mcen" for s in ("", "s")), text


def test_the_screen_says_the_store_is_not_what_was_declared():
    decl = _decl(alice=FA, master=FM)
    assert "encrypted for 1 key(s), the declaration names 2" in _info(
        decl, st=S.Store(exists=True, readable=True, gpg_id=[FA], signed=True))
    assert "carries no signature" in _info(decl, st=S.Store(exists=True, readable=True, gpg_id=[FA, FM]))
    text = _info(decl, st=S.Store(exists=True, readable=True))
    assert "no recipients yet (no .gpg-id)" in text and "signature" not in text
    assert "does not exist: the first row makes it" in _info(decl, me="master", st=S.Store())
    assert "a master makes it from this screen" in _info(decl, st=S.Store())
    assert "cannot be read by your account" in _info(decl, st=S.Store(exists=True))


def test_each_entry_says_for_whom():
    fa = "6C584B2FC5D7944BC14AFBD08929E4468F7BB537"
    decl = _decl(alice=fa, carl=FC)
    keys = {fa: {"03D6C0C67E0AEB2B"}, FC: {"6B333DD017129011"}}
    st = S.Store(exists=True, readable=True, entries=[
        S.Entry("srv/db", REAL_IDS), S.Entry("mine", ["03D6C0C67E0AEB2B", "DEADBEEFDEADBEEF"]),
        S.Entry("odd", None)])
    rows = TS.entry_rows(t, decl, st, keys)
    assert "srv/db" in rows[0] and "encrypted for the 2 declared key(s)" in rows[0]
    assert "not encrypted for carl" in rows[1] and "also for a key nobody declared" in rows[1]
    assert "not read" in rows[2]


def test_a_secret_key_list():
    colons = "sec:u:255:22:EE12A5E763AD70B6:1::u:::scESC:::+:::23::0:\nfpr:::::::::09D22F3EE1829B5BB6CCF426EE12A5E763AD70B6:\n" \
             "grp:::::::::AAAA:\nuid:u::::1::X::ana <ana@example.invalid>::::::::::0:\n" \
             "ssb:u:255:18:6B333DD017129011:1::::::e:::+:::23:\nfpr:::::::::283601AE4A48883B280F3EAA6B333DD017129011:\n"
    assert TS.secret_keys(colons) == [("09D22F3EE1829B5BB6CCF426EE12A5E763AD70B6", "ana <ana@example.invalid>")]


class _Ran:
    """subprocess.run as the screen calls it: pass never started."""

    def __init__(self, code=0):
        self.calls: "list[tuple[list[str], dict]]" = []
        self.code = code

    def __call__(self, argv, **kw):
        self.calls.append((list(argv), kw.get("env") or {}))
        return SimpleNamespace(returncode=self.code, stdout=b"", stderr=b"")


@pytest.fixture
def scene(monkeypatch, capsys):
    """The secret notepad's screen: alice holds it with a key; two entries."""
    import subprocess
    from bob import _collector
    from bob.tui import audit
    decl = _decl(alice=FA, master=FM)
    state = SimpleNamespace(decl=decl, ran=_Ran(), recorded=[], synced=[], editor=("nano", ["/usr/bin/nano", "-I"]),
                            shm=True, privileged=True, euid=1000, typed=[],
                            store=S.Store(exists=True, readable=True, gpg_id=[FA, FM], signed=True,
                                          entries=[S.Entry("srv/db", ["A"]), S.Entry("web", ["A"])]))
    monkeypatch.setattr(team, "load", lambda: state.decl)
    monkeypatch.setattr(S, "look", lambda: state.store)
    monkeypatch.setattr(S, "key_ids", lambda run=None: {FA: {"A"}, FM: {"A"}})
    monkeypatch.setattr(S, "editor", lambda: state.editor)
    monkeypatch.setattr(S, "tool", lambda: "/usr/bin/pass")
    monkeypatch.setattr(S, "shm_ok", lambda: state.shm)
    monkeypatch.setattr(S, "ran", lambda action, entry, code, *, t, say=None: state.recorded.append(
        (action, entry, code)) or True)
    monkeypatch.setattr(S, "sync_served", lambda *, t, say=None: state.synced.append(1) or "made")
    monkeypatch.setattr(_collector, "privileged", lambda: state.privileged)
    monkeypatch.setattr(os, "geteuid", lambda: state.euid)
    monkeypatch.setattr(subprocess, "run", state.ran)
    monkeypatch.setattr(audit, "_wait_enter", lambda text: None)
    monkeypatch.setattr("bob.tui.switch._paused", lambda argv: None)
    monkeypatch.setattr(TS, "_tty", lambda: "/dev/pts/9")
    monkeypatch.setattr("bob.manage_logs._context_input", lambda *a: state.typed.pop(0))
    monkeypatch.setattr(_Curses, "def_prog_mode", staticmethod(lambda: None), raising=False)
    monkeypatch.setattr(_Curses, "endwin", staticmethod(lambda: None), raising=False)
    monkeypatch.setattr(_Curses, "reset_prog_mode", staticmethod(lambda: None), raising=False)
    state.capsys = capsys
    return state


def _run(keys):
    scr = _Screen(keys)
    status = TS.run(scr, _Curses, t, False)
    return scr, status


def test_a_member_is_not_offered_the_reencryption(scene):
    scr, _ = _run([ESC])
    assert "⏎ show entry" in scr.frames[0] and "e edit entry" in scr.frames[0]
    assert "n new entry" in scr.frames[0] and "d delete entry" in scr.frames[0] and "m my key" in scr.frames[0]
    assert "re-encrypt" not in scr.frames[0]
    assert "srv/db" in scr.frames[0] and "web" in scr.frames[0]


def test_c_is_refused_to_a_member(scene):
    _run([ord("c"), ESC])
    assert scene.ran.calls == []


def test_a_master_is_offered_it(scene, monkeypatch):
    monkeypatch.setattr(team, "_actor", lambda: "master")
    scr, _ = _run([ESC])
    assert "c re-encrypt" in scr.frames[0]


def test_enter_shows_the_entry_on_the_terminal_then_clears_it(scene):
    scr, _ = _run([ENTER, ESC])
    ((argv, env),) = scene.ran.calls
    assert argv == ["pass", "show", "srv/db"]
    assert env["PASSWORD_STORE_DIR"] == str(S.DIR) and env["PASSWORD_STORE_SIGNING_KEY"] == FM
    assert env["GPG_TTY"] == "/dev/pts/9" and env["EDITOR"] == "/usr/bin/nano -I"
    assert scene.recorded == [("show", "srv/db", 0)]
    assert TS.CLEAR in scene.capsys.readouterr().out
    assert "pass ended with code 0" in scr.frames[1]


def test_e_edits_the_entry_under_the_cursor(scene):
    _run([DOWN, ord("e"), ESC])
    assert [a for a, _e in scene.ran.calls] == [["pass", "edit", "web"]]
    assert scene.recorded == [("edit", "web", 0)]
    assert TS.CLEAR not in scene.capsys.readouterr().out


def test_an_editor_bob_did_not_measure_is_refused(scene):
    scene.editor = ("emacs", None)
    scr, _ = _run([ord("e"), ord("n"), ESC])
    assert scene.ran.calls == [] and scene.recorded == []
    assert "Editor emacs: not one BOB measured" in scr.frames[1]


def test_without_dev_shm_no_edit(scene):
    scene.shm = False
    scr, _ = _run([ord("e"), ESC])
    assert scene.ran.calls == [] and "cannot be written" in scr.frames[1]


def test_n_makes_the_entry_named(scene):
    scene.typed = ["mail/smtp"]
    _run([ord("n"), ESC])
    assert [a for a, _e in scene.ran.calls] == [["pass", "edit", "mail/smtp"]]
    assert scene.recorded == [("new", "mail/smtp", 0)]


@pytest.mark.parametrize("typed", ["../x", "-x", "web"])
def test_n_refuses_a_name_bob_does_not_pass_on_or_one_taken(scene, typed):
    scene.typed = [typed]
    scr, _ = _run([ord("n"), ESC])
    assert scene.ran.calls == [] and "not a name BOB passes on, or an entry by that name exists" in scr.frames[1]


def test_d_deletes_after_y(scene):
    _run([ord("d"), ord("y"), ESC])
    assert [a for a, _e in scene.ran.calls] == [["pass", "rm", "-f", "srv/db"]]
    assert scene.recorded == [("delete", "srv/db", 0)]


def test_d_without_y_deletes_nothing(scene):
    _run([ord("d"), ord("n"), ESC])
    assert scene.ran.calls == [] and scene.recorded == []


def test_c_reencrypts_for_the_declared_keys(scene, monkeypatch):
    monkeypatch.setattr(team, "_actor", lambda: "master")
    _run([ord("c"), ord("y"), ESC])
    assert [a for a, _e in scene.ran.calls] == [["pass", "init", FA, FM]]
    assert scene.recorded == [("reencrypt", "", 0)]


def test_a_code_that_is_not_0_is_said(scene):
    scene.ran.code = 2
    scr, _ = _run([ENTER, ESC])
    assert "pass ended with code 2" in scr.frames[1] and scene.recorded == [("show", "srv/db", 2)]


def test_as_root_pass_is_not_run(scene):
    scene.euid = 0
    scr, _ = _run([ENTER, ESC])
    assert scene.ran.calls == [] and "not as root" in scr.frames[1]


def test_without_sudo_bob_pass_is_not_run(scene):
    scene.privileged = False
    scr, _ = _run([ENTER, ESC])
    assert scene.ran.calls == [] and "needs sudo bob --manage-team" in scr.frames[1]


def test_without_a_key_pass_is_not_run(scene, monkeypatch):
    monkeypatch.setattr(team, "_actor", lambda: "carl")
    scr, _ = _run([ENTER, ESC])
    assert scene.ran.calls == [] and "what stops it is said above" in scr.frames[1]


def test_an_entry_with_a_name_bob_does_not_pass_on_is_left(scene):
    scene.store.entries = [S.Entry("a b", ["A"])]
    scr, _ = _run([ENTER, ESC])
    assert scene.ran.calls == [] and "not an entry name BOB passes on" in scr.frames[1]


def test_a_master_makes_the_store_from_its_first_row(scene, monkeypatch):
    monkeypatch.setattr(team, "_actor", lambda: "master")
    scene.store = S.Store()
    scr, _ = _run([ENTER, ord("y"), ESC])
    assert "Make the secret notepad" in scr.frames[0] and scene.synced == [1]


def test_a_member_has_no_such_row(scene):
    scene.store = S.Store()
    scr, _ = _run([ENTER, ESC])
    assert "Make the secret notepad" not in scr.frames[0] and scene.synced == [] and scene.ran.calls == []


def test_without_root_the_store_is_not_made(scene, monkeypatch):
    monkeypatch.setattr(team, "_actor", lambda: "master")
    scene.store = S.Store()
    scene.privileged = False
    scr, _ = _run([ENTER, ESC])
    assert scene.synced == [] and "needs root" in scr.frames[1]


def test_m_declares_the_key_chosen_and_adds_it_to_the_keyring(scene, monkeypatch, store):
    store.mkdir()
    colons = b"sec:u:255:22:X:1::u:::scESC:\nfpr:::::::::" + FA.encode() + b":\nuid:u::::1::X::ana::\n"
    commands = []

    def run(argv, **kw):
        scene.ran.calls.append((list(argv), {}))
        return SimpleNamespace(returncode=0, stdout=colons if "--list-secret-keys" in argv else b"PUB", stderr=b"")
    import subprocess
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr("bob.tui.team._command", lambda s, c, t, args: commands.append(args) or "declared")
    scene.decl.keys.pop("alice")
    asked = []
    # The choice screen reads get_wch and takes any error for "no key": never
    # driven by a fake screen (an endless loop), its answer given here.
    monkeypatch.setattr("bob.tui.cron._curses_choice_screen",
                        lambda stdscr, t, title, prompt, options, sel, topic: asked.append((options, topic)) or 0)
    _run([ord("m"), ESC])
    assert asked == [([FA + "  ana"], "secret_my_key")]
    assert commands == [["key", FA]]
    assert scene.ran.calls[-1][0] == ["gpg", "--batch", "--no-default-keyring", "--keyring",
                                      str(store / S.KEYRING), "--import"]
    assert scene.recorded == [("key", "", 0)]


def test_m_without_a_secret_key_says_how_to_make_one(scene, monkeypatch):
    import subprocess
    monkeypatch.setattr(subprocess, "run", lambda argv, **kw: SimpleNamespace(returncode=2, stdout=b"", stderr=b""))
    scr, _ = _run([ord("m"), ESC])
    assert "gpg --full-generate-key" in scr.frames[1]


def test_the_notepads_list_opens_the_secret_notepad_from_its_first_row(monkeypatch):
    from bob.tui import notepads as TN
    monkeypatch.setattr(team, "load", lambda: _decl())
    monkeypatch.setattr(TN, "rows", lambda decl, t: ([("  x", "body")], ["pad"]))
    opened = []
    monkeypatch.setattr(TS, "run", lambda *a: opened.append(1) or "back")
    scr = _Screen([ENTER, ESC])
    TN.run(scr, _Curses, t, False)
    frame = scr.frames[0]
    assert opened == [1] and -1 < frame.find("The secret notepad (pass)") < frame.find("  x")


def test_the_keys_and_the_help_are_tabled():
    from bob.tui import key_table
    topics = [topic for _w, screens in key_table.SCREENS for topic, _k in screens]
    assert "secret" in topics and "secret_my_key" in topics
    for topic in ("secret", "secret_my_key"):
        assert t(f"screen_help.{topic}.body") != f"screen_help.{topic}.body"
    assert _keys.REENCRYPT in TS._MASTER_KEYS and _keys.REENCRYPT not in TS._KEYS


class _Drawn(_Screen):
    """A fake screen that keeps each piece written with its attribute."""

    def __init__(self):
        super().__init__([])
        self.pieces: "list[tuple[str, int]]" = []

    def addstr(self, row, col, text, attr=0):
        self.pieces.append((text, attr))
        super().addstr(row, col, text, attr)


def _pieces(monkeypatch, body, has_color):
    from bob.tui import fixlog as _fl
    monkeypatch.setattr(_Curses, "color_pair", staticmethod(lambda n: n << 8), raising=False)
    scr = _Drawn()
    _fl._draw(scr, _Curses, t, "title", body, TS._KEYS, has_color, 0, None, "")
    return dict(scr.pieces)


@pytest.mark.parametrize("has_color", [False, True])
def test_pass_is_drawn_in_the_tools_blue_on_its_bold_line(monkeypatch, has_color):
    """The user, 11 December 2026: "pass" set apart ("n'est toujours pas en
    gras !!!"), "is not installed" bold again, then a package's or a tool's
    name in blue, in general. The attribute each piece is DRAWN with is
    checked, not the mark."""
    from bob.tui._palette import TOOL
    monkeypatch.setattr("bob.checks._run.install_command", lambda *a, **k: "sudo apt install -y pass")
    body = TS.info_lines(t, _decl(), "alice", S.Store(), ("nano", ["/usr/bin/nano", "-I"]), None, True, False)[:1]
    drawn = _pieces(monkeypatch, body, has_color)
    rest = " is not installed: "
    assert drawn[rest] & _Curses.A_BOLD and not drawn[rest] & _Curses.A_UNDERLINE
    if has_color:
        assert drawn["pass"] == _Curses.color_pair(TOOL) | _Curses.A_BOLD
        assert drawn["pass"] != drawn["sudo apt install -y pass"] != drawn[rest]
    else:
        assert drawn["pass"] == _Curses.A_BOLD | _Curses.A_UNDERLINE


def test_the_editor_command_is_violet_whole_a_refused_one_named_in_blue():
    """The user, 11 December 2026: "une commande doit être entièrement violette"."""
    from bob import _names
    lines = TS.info_lines(t, _decl(), "alice", S.Store(), ("nano", ["/usr/bin/nano", "-I"]), "/usr/bin/pass", True,
                          False)
    line = next(ln for ln, _k in lines if "/usr/bin/nano -I" in ln)
    assert _names.tone("/usr/bin/nano -I", "verbatim") in line
    assert [k for _p, k in _names.segments(_names.tools_marked(line)) if k] == ["verbatim"]
    lines = TS.info_lines(t, _decl(), "alice", S.Store(), ("emacs", None), "/usr/bin/pass", True, False)
    assert any(_names.tool("emacs") in ln for ln, _k in lines)


def test_on_a_bold_line_a_strong_word_is_underlined_too(monkeypatch):
    from bob import _names
    drawn = _pieces(monkeypatch, [("  a " + _names.strong("word") + " here", "warn")], False)
    assert drawn["word"] == _Curses.A_BOLD | _Curses.A_UNDERLINE and drawn["  a "] == _Curses.A_BOLD


def test_on_a_plain_line_a_strong_word_is_bold_only(monkeypatch):
    """The team's group on --manage-team (asked bold, 11 December 2026): not underlined."""
    from bob import _names
    from bob.tui import fixlog as _fl
    scr = _Drawn()
    _fl._draw(scr, _Curses, t, "title", [("  group " + _names.strong("bobteam") + " here", "body")], TS._KEYS,
              False, 0, None, "")
    drawn = dict(scr.pieces)
    assert drawn["bobteam"] == _Curses.A_BOLD


def test_the_palette_makes_the_tools_blue():
    from bob.tui import _palette
    made = {}

    class Curses:
        COLOR_BLACK, COLOR_RED, COLOR_GREEN, COLOR_YELLOW, COLOR_BLUE, COLOR_MAGENTA, COLOR_CYAN, COLOR_WHITE = range(8)
        COLORS = 8

        class error(Exception):
            pass

        @staticmethod
        def has_colors():
            return True

        @staticmethod
        def start_color():
            pass

        @staticmethod
        def use_default_colors():
            pass

        @staticmethod
        def init_pair(n, fg, bg):
            made[n] = (fg, bg)
    assert _palette.init_palette(Curses)
    assert made[_palette.TOOL] == (Curses.COLOR_BLUE, -1)
    Curses.COLORS = 256
    _palette.init_palette(Curses)
    assert made[_palette.TOOL] == (_palette.BLUE_256, -1)
