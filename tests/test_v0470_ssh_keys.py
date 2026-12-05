"""v0.47.0 (B-069) — the account's SSH keys: what is read, what is said.

Keys are built here byte by byte (the wire format of RFC 4251, the
``openssh-key-v1`` container): no ssh-keygen needed, no real key in the
repository. One public key made by ssh-keygen (4 December 2026, thrown away)
pins the fingerprint to what ``ssh-keygen -l -E sha256`` printed for it.
"""

from __future__ import annotations

import base64
import json
import os

import pytest

from bob import i18n
from bob import ssh_keys as K
from bob.tui import ssh_keys as S

_REAL_AGENT = K.agent_fingerprints          # conftest replaces it for every test

#: ssh-keygen -t ed25519, its .pub, and what ``ssh-keygen -l -E sha256`` printed.
_ED_PUB = ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINeK3+TTF34hq0VlOrkbTpkW/nYg2RQVJrVoIuugfXRb "
           "test — a@b — 2026-12-04")
_ED_FP = "SHA256:mqBbvZkOjs8vxy0h5Ul0fT7WBADSZyQErjDmkpYUooc"


def _s(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def ed(seed: int = 1) -> bytes:
    return _s(b"ssh-ed25519") + _s(bytes([seed]) * 32)


def rsa(bits: int = 3072) -> bytes:
    n = (1 << (bits - 1) | 1).to_bytes(bits // 8, "big")
    return _s(b"ssh-rsa") + _s(b"\x01\x00\x01") + _s(b"\x00" + n)


def pub(blob: bytes, comment: str = "") -> str:
    algo = blob[4:4 + int.from_bytes(blob[:4], "big")].decode()
    return f"{algo} {base64.b64encode(blob).decode()} {comment}".rstrip() + "\n"


def private(blob: bytes, cipher: bytes = b"none") -> str:
    kdf = b"bcrypt" if cipher != b"none" else b"none"
    data = (b"openssh-key-v1\x00" + _s(cipher) + _s(kdf) + _s(b"") + (1).to_bytes(4, "big")
            + _s(blob) + _s(b"\x00" * 64))
    body = base64.b64encode(data).decode()
    lines = [body[i:i + 70] for i in range(0, len(body), 70)]
    return "-----BEGIN OPENSSH PRIVATE KEY-----\n" + "\n".join(lines) + "\n-----END OPENSSH PRIVATE KEY-----\n"


@pytest.fixture
def home(tmp_path):
    (tmp_path / ".ssh").mkdir(mode=0o700)
    return tmp_path


def put(home, name: str, text: str, mode: int = 0o600) -> None:
    path = home / ".ssh" / name
    path.write_text(text)
    path.chmod(mode)


def one(home, name: str):
    return next(k for k in K.keys(home, agent=False).keys if k.name == name)


@pytest.fixture
def en():
    before = i18n.current_lang()
    i18n.init("en")
    yield i18n.t
    i18n.init(before)


# --- the public part ---------------------------------------------------------------------------

def test_the_fingerprint_is_the_one_ssh_keygen_prints():
    algo, blob, comment = K.parse_pub(_ED_PUB)
    assert algo == "ssh-ed25519" and comment == "test — a@b — 2026-12-04"
    assert K.fingerprint(blob) == _ED_FP


@pytest.mark.parametrize("blob, algo, bits", [
    (ed(), "ssh-ed25519", 256), (rsa(3072), "ssh-rsa", 3072), (rsa(4096), "ssh-rsa", 4096),
    (b"", "ecdsa-sha2-nistp384", 384), (b"", "sk-ssh-ed25519@openssh.com", 256),
    (b"", "sk-ecdsa-sha2-nistp256@openssh.com", 256)])
def test_the_size_is_read_from_the_key(blob, algo, bits):
    assert K.bits_of(algo, blob) == bits


@pytest.mark.parametrize("line", [
    "ssh-rsa " + base64.b64encode(ed()).decode(),              # the blob says ed25519
    "ssh-ed25519 not-base64!",
    "ssh-foo " + base64.b64encode(_s(b"ssh-foo")).decode(),   # no such algorithm
    "", "# ssh-ed25519 AAAA"])
def test_a_line_that_is_not_a_public_key_is_not_read_as_one(line):
    assert K.parse_pub(line) is None


# --- the keys of ~/.ssh ------------------------------------------------------------------------

def test_a_private_key_and_its_pub_are_one_key(home):
    put(home, "id_ed25519", private(ed()))
    put(home, "id_ed25519.pub", pub(ed(), "deploy — me@host — 2026-12-04"), 0o644)
    key = one(home, "id_ed25519")
    assert key.private and key.public and key.kind == "ed25519" and key.bits == 256
    assert key.comment == "deploy — me@host — 2026-12-04" and key.passphrase is False and not key.mismatch
    assert key.fingerprint == K.fingerprint(ed()) and key.default_name


def test_a_private_key_without_its_pub_still_has_its_fingerprint(home):
    put(home, "work", private(rsa(), b"aes256-ctr"))
    put(home, "work.pub.bak", pub(ed()))                       # not a .pub: not read
    key = one(home, "work")
    assert key.public is None and key.fingerprint == K.fingerprint(rsa()) and key.bits == 3072
    assert key.passphrase is True and not key.default_name


def test_a_pub_that_is_not_its_key_s_is_said(home):
    put(home, "k", private(ed(1)))
    put(home, "k.pub", pub(ed(2)))
    key = one(home, "k")
    assert key.mismatch and key.fingerprint == K.fingerprint(ed(1))


def test_an_old_pem_key_is_typed_from_its_header(home):
    put(home, "old", "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nAAAA\n-----END RSA PRIVATE KEY-----\n")
    key = one(home, "old")
    assert key.pem and key.kind == "rsa" and key.passphrase is True and key.fingerprint == ""


def test_a_public_key_alone_and_a_certificate(home):
    put(home, "laptop.pub", pub(ed(3)), 0o644)
    put(home, "id_ed25519", private(ed()))
    put(home, "id_ed25519-cert.pub", "ssh-ed25519-cert-v01@openssh.com AAAA\n", 0o644)
    panel = K.keys(home, agent=False)
    assert sorted(k.name for k in panel.keys) == ["id_ed25519", "laptop.pub"[:-4]]
    assert one(home, "laptop").private is None
    assert one(home, "id_ed25519").certificate is not None


def test_the_files_beside_the_keys_are_not_keys(home):
    for name in ("config", "known_hosts", "known_hosts.old", "authorized_keys", "authorized_keys2",
                 "environment", "rc", "notes.txt"):
        put(home, name, "x\n")
    (home / ".ssh" / "retired").mkdir()
    assert K.keys(home, agent=False).keys == []


def test_a_fifo_named_like_a_key_is_not_waited_on(home):
    os.mkfifo(home / ".ssh" / "id_fifo")
    key = one(home, "id_fifo")
    assert key.fingerprint == "" and key.passphrase is None


def test_an_unreadable_folder_is_never_said_empty(home):
    (home / ".ssh").chmod(0)
    try:
        if os.access(home / ".ssh", os.R_OK):
            pytest.skip("root reads a 000 folder")
        assert K.keys(home, agent=False).folder == "unreadable"
    finally:
        (home / ".ssh").chmod(0o700)


def test_no_folder_is_said_absent(tmp_path):
    assert K.keys(tmp_path, agent=False).folder == "absent"


# --- where a key serves ------------------------------------------------------------------------

def test_identityfile_lines_are_matched_under_their_host_or_match(home):
    put(home, "a", private(ed(1)))
    put(home, "b", private(ed(2)))
    put(home, "c", private(ed(3)))
    (home / ".ssh" / "conf.d").mkdir()
    put(home, "config", "IdentityFile ~/.ssh/a\nHost srv *.lan\n  IdentityFile=%d/.ssh/b\n"
                        "  # IdentityFile ~/.ssh/c\nMatch host x\n  IdentityFile ~/.ssh/%h\n"
                        "Include conf.d/*\n")
    put(home, "conf.d/x", 'Host y\n  IdentityFile "c"\n')
    assert one(home, "a").config == [(str(home / ".ssh" / "config"), 1, "*")]
    assert one(home, "b").config == [(str(home / ".ssh" / "config"), 3, "Host srv *.lan")]
    assert one(home, "c").config == [(str(home / ".ssh" / "conf.d" / "x"), 2, "Host y")]
    named = [p for *_r, p in K.config_identities(home)]
    assert None in named                                        # %h: not resolved, not matched


def test_a_key_in_the_account_s_authorized_keys_is_said(home):
    put(home, "id_ed25519", private(ed()))
    put(home, "authorized_keys", 'from="192.0.2.1",no-pty ' + pub(ed(), "x"))
    put(home, "other", private(ed(9)))
    assert one(home, "id_ed25519").authorized and not one(home, "other").authorized


@pytest.fixture
def ssh_add(tmp_path, monkeypatch):
    def _set(code: int, out: str = ""):
        tool = tmp_path / "bin" / "ssh-add"
        tool.parent.mkdir(exist_ok=True)
        tool.write_text(f"#!/bin/sh\nprintf '%s' '{out}'\nexit {code}\n")
        tool.chmod(0o755)
        monkeypatch.setenv("PATH", str(tool.parent))
        monkeypatch.setenv("SSH_AUTH_SOCK", "/nonexistent")
    return _set


def test_the_agent_s_answers(ssh_add, monkeypatch):
    ssh_add(0, "256 SHA256:abc me (ED25519)\n3072 SHA256:def x (RSA)\n")
    assert _REAL_AGENT() == ("listed", {"SHA256:abc", "SHA256:def"})
    ssh_add(1, "The agent has no identities.\n")
    assert _REAL_AGENT() == ("empty", set())
    ssh_add(2)
    assert _REAL_AGENT() == ("unreachable", set())
    monkeypatch.delenv("SSH_AUTH_SOCK")
    assert _REAL_AGENT() == ("no_socket", set())


def test_a_key_is_said_loaded_only_when_the_agent_answered(home, monkeypatch):
    put(home, "id_ed25519", private(ed()))
    monkeypatch.setattr(K, "agent_fingerprints", lambda: ("listed", {K.fingerprint(ed())}))
    assert K.keys(home).keys[0].agent is True
    monkeypatch.setattr(K, "agent_fingerprints", lambda: ("empty", set()))
    assert K.keys(home).keys[0].agent is False
    monkeypatch.setattr(K, "agent_fingerprints", lambda: ("unreachable", set()))
    panel = K.keys(home)
    assert panel.keys[0].agent is None and panel.agent == "unreachable"


# --- BOB's register ----------------------------------------------------------------------------

def _register(home, data) -> None:
    path = K.registry_path(home)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data))


def test_what_bob_wrote_is_found_by_fingerprint(home):
    put(home, "id_ed25519", private(ed()))
    entry = {"created": "2026-12-04T10:15:00+01:00", "account": "alice", "host": "box", "usage": "git"}
    _register(home, {"keys": {K.fingerprint(ed()): entry, "SHA256:x": {"created": 1}}})
    assert one(home, "id_ed25519").record == entry
    assert list(K.read_registry(home)[0]) == [K.fingerprint(ed())]       # the bad entry left out


@pytest.mark.parametrize("data, state", [("{not json", "malformed"), ('{"keys": []}', "malformed"),
                                         ("[]", "malformed")])
def test_a_register_bob_cannot_read_is_said(home, data, state):
    _register(home, data)
    assert K.read_registry(home) == ({}, state)


def test_no_register_is_said_absent(home):
    assert K.read_registry(home) == ({}, "absent")


# --- what the sheet says -----------------------------------------------------------------------

def _sheet(t, home, name, agent="no_socket", registry="absent"):
    return "\n".join(text for text, _kind in S.sheet_lines(t, one(home, name), agent, registry, home))


def test_the_sheet_of_a_key_made_outside_bob(en, home):
    put(home, "id_ed25519", private(ed()))
    put(home, "id_ed25519.pub", pub(ed(), "laptop"), 0o644)
    put(home, "config", "Host git\n  IdentityFile ~/.ssh/id_ed25519\n")
    shown = _sheet(en, home, "id_ed25519")
    assert "Ed25519, 256 bits" in shown and K.fingerprint(ed()) in shown and "laptop" in shown
    assert "The comment is public" in shown
    assert "none — whoever reads the file uses the key" in shown
    assert "Made outside BOB (not in its register)" in shown
    assert "~/.ssh/config, line 2 (Host git): IdentityFile" in shown
    assert "One of ssh's default names" in shown
    assert "no SSH_AUTH_SOCK in BOB's environment" in shown
    assert "These are the files' dates" in shown
    assert shown.rstrip().endswith("Not measured: the servers where this key is installed, and when it was "
                                   "last used.")


def test_the_sheet_of_a_key_bob_made(en, home):
    put(home, "id_ed25519_git", private(ed(), b"aes256-ctr"))
    _register(home, {"keys": {K.fingerprint(ed()): {"created": "2026-12-04T10:15:00+01:00", "account": "alice",
                                                    "host": "box", "usage": "git forge"}}})
    shown = _sheet(en, home, "id_ed25519_git")
    assert ("BOB's register says (a file of this account's, not a proof): made 2026-12-04 at 10:15, "
            "by alice on box.") in shown and "Purpose: git forge" in shown
    assert "Passphrase     yes" in shown and "One of ssh's default names" not in shown
    assert "Named by no IdentityFile" in shown and "not read: it is in the .pub file, absent" in shown


def test_an_identityfile_bob_does_not_resolve_is_said_never_named_by_none(en, home):
    """v0.47.0 self-review — a %h line, or a config file not read, could name
    this key: the sheet says what was not compared, never 'named by no
    IdentityFile'."""
    put(home, "k", private(ed()))
    put(home, "config", "Host x\n  IdentityFile ~/.ssh/%h\n")
    shown = _sheet(en, home, "k")
    assert "Not compared with this key: ~/.ssh/config, line 2 — a token BOB does not resolve" in shown
    assert "Named by no IdentityFile" not in shown
    (home / ".ssh" / "config").unlink()
    (home / ".ssh" / "config").mkdir()                   # there, but not a file BOB reads
    assert one(home, "k").config_unread == [(str(home / ".ssh" / "config"), 0)]
    shown = _sheet(en, home, "k")
    assert "Not compared with this key: ~/.ssh/config (not read)" in shown
    assert "Named by no IdentityFile" not in shown
    (home / ".ssh" / "config").rmdir()
    assert "Named by no IdentityFile" in _sheet(en, home, "k")


def test_a_private_key_open_to_others_is_said(en, home):
    put(home, "k", private(ed()), 0o640)
    assert "Mode 640 opens it to others than its owner: OpenSSH refuses to load" in _sheet(en, home, "k")
    put(home, "k", private(ed()), 0o600)
    assert "opens it to others" not in _sheet(en, home, "k")


def test_the_sheet_says_an_unreadable_register(en, home):
    put(home, "k", private(ed()))
    assert "is not valid: who made each key is not said" in _sheet(en, home, "k", registry="malformed")


def test_the_sheet_says_an_authorized_key_and_the_agent(en, home):
    put(home, "k", private(ed()))
    put(home, "authorized_keys", pub(ed()))
    key = one(home, "k")
    key.agent = True
    shown = "\n".join(x for x, _ in S.sheet_lines(en, key, "listed", "absent", home))
    assert "Loaded in the agent (ssh-add -l)." in shown
    assert "whoever holds this private key logs in here as this account" in shown


def test_the_sheet_in_french():
    before = i18n.current_lang()
    i18n.init("fr")
    try:
        lines = S.sheet_lines(i18n.t, K.Key("k"), "not_asked", "absent")
        shown = "\n".join(x for x, _ in lines)
        assert "Créée hors de BOB" in shown and "Non mesuré : les serveurs" in shown
    finally:
        i18n.init(before)


def test_no_test_asks_the_agent_of_the_machine_running_the_suite(ssh_add):
    """conftest's seam: an agent that answers (the developer's, a runner's) is
    never asked — the default is the agent's absence."""
    ssh_add(0, "256 SHA256:host me (ED25519)\n")
    assert K.agent_fingerprints() == ("no_socket", set())


# --- making a key (step 3) ---------------------------------------------------------------------

def test_the_name_proposed_never_takes_a_file_already_there(home):
    assert K.proposed_name("ed25519", "Git forge!", home) == "id_ed25519_git_forge"
    put(home, "id_ed25519_git_forge.pub", pub(ed()))
    assert K.proposed_name("ed25519", "Git forge!", home) == "id_ed25519_git_forge_2"
    assert K.proposed_name("ed25519-sk", "", home) == "id_ed25519_sk"


def test_the_comment_proposed_says_purpose_account_machine_day(monkeypatch):
    monkeypatch.setattr(K, "account_and_host", lambda: ("alice", "box"))
    assert K.proposed_comment(" git ", "2026-12-04") == "git — alice@box — 2026-12-04"
    assert K.proposed_comment("", "2026-12-04") == "alice@box — 2026-12-04"


@pytest.mark.parametrize("name, comment, why", [
    ("../x", "c", "bad_name"), ("x.pub", "c", "bad_name"), (".hidden", "c", "bad_name"), ("", "c", "bad_name"),
    ("taken", "c", "name_taken"), ("ok", "two\nlines", "bad_comment"), ("ok", "esc\x1b[2J", "bad_comment")])
def test_what_is_refused_before_ssh_keygen_runs(home, name, comment, why):
    put(home, "taken.pub", pub(ed()))
    with pytest.raises(K.SshKeyError) as exc:
        K.check_new(name, comment, home)
    assert exc.value.key == why


def test_a_key_is_never_made_in_a_home_this_account_does_not_own(home, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: os.getuid() + 1)
    with pytest.raises(K.SshKeyError) as exc:
        K.check_new("ok", "c", home)
    assert exc.value.key == "not_your_home"


def test_ssh_keygen_is_never_given_the_passphrase(home, monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/" + name)
    for kind in K.KINDS:
        argv = K.keygen_command(kind, "k", "c — a@b", home)
        assert argv[0] == "/usr/bin/ssh-keygen" and "-N" not in argv and "-P" not in argv
        assert argv[-4:] == ["-C", "c — a@b", "-f", str(home / ".ssh" / "k")]
    assert K.keygen_command("rsa", "k", "c", home)[1:5] == ["-t", "rsa", "-b", "4096"]


def test_ssh_is_made_private_when_absent(tmp_path):
    assert K.ensure_ssh_dir(tmp_path) is True and (tmp_path / ".ssh").stat().st_mode & 0o777 == 0o700
    assert K.ensure_ssh_dir(tmp_path) is False


def test_the_register_keeps_the_other_keys_and_is_private(home, monkeypatch):
    monkeypatch.setattr(K, "account_and_host", lambda: ("alice", "box"))
    put(home, "a", private(ed(1)))
    put(home, "b", private(ed(2)))
    K.record_key(home, one(home, "a"), "git", when="2026-12-04T10:00:00+01:00")
    K.record_key(home, one(home, "b"), " backup ", when="2026-12-04T11:00:00+01:00")
    entries, state = K.read_registry(home)
    assert state == "read" and set(entries) == {K.fingerprint(ed(1)), K.fingerprint(ed(2))}
    assert entries[K.fingerprint(ed(2))] == {"created": "2026-12-04T11:00:00+01:00", "account": "alice",
                                             "host": "box", "usage": "backup", "file": str(home / ".ssh" / "b")}
    assert K.registry_path(home).stat().st_mode & 0o777 == 0o600


def test_a_register_bob_cannot_read_is_never_replaced(home):
    put(home, "a", private(ed(1)))
    _register(home, "{not json")
    with pytest.raises(K.SshKeyError) as exc:
        K.record_key(home, one(home, "a"), "git")
    assert exc.value.key == "registry_malformed" and K.registry_path(home).read_text() == "{not json"


def test_a_security_key_is_seen_from_its_hid_descriptor(tmp_path, monkeypatch):
    monkeypatch.setattr(K, "_HIDRAW", tmp_path)
    assert K.fido_present() is False and "ed25519-sk" not in K.offered_kinds()
    (tmp_path / "hidraw0" / "device").mkdir(parents=True)
    (tmp_path / "hidraw0" / "device" / "report_descriptor").write_bytes(b"\x05\x01\x09\x06")   # a keyboard
    assert K.fido_present() is False
    (tmp_path / "hidraw1" / "device").mkdir(parents=True)
    (tmp_path / "hidraw1" / "device" / "report_descriptor").write_bytes(b"\x06\xd0\xf1\x09\x01")
    assert K.fido_present() is True and K.offered_kinds()[-2:] == ["ed25519-sk", "ecdsa-sk"]


# --- managing a key (step 4) -------------------------------------------------------------------

@pytest.fixture
def tools(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/" + name)


def test_the_commands_of_a_key(home, tools):
    put(home, "k", private(ed()))
    key = one(home, "k")
    path = str(home / ".ssh" / "k")
    assert K.comment_command(key, "new — a@b") == ["/usr/bin/ssh-keygen", "-c", "-C", "new — a@b", "-f", path]
    assert K.passphrase_command(key) == ["/usr/bin/ssh-keygen", "-p", "-f", path]
    assert K.agent_command(key, 3600) == ["/usr/bin/ssh-add", "-t", "3600", path]
    assert K.agent_command(key, 0) == ["/usr/bin/ssh-add", path]
    assert K.agent_command(key, None) == ["/usr/bin/ssh-add", "-d", path]
    with pytest.raises(K.SshKeyError) as exc:
        K.comment_command(key, "two\nlines")
    assert exc.value.key == "bad_comment"


def test_a_public_key_alone_has_no_comment_nor_passphrase_to_change(home, tools):
    put(home, "laptop.pub", pub(ed()), 0o644)
    key = one(home, "laptop")
    for call in (lambda: K.comment_command(key, "x"), lambda: K.passphrase_command(key)):
        with pytest.raises(K.SshKeyError) as exc:
            call()
        assert exc.value.key == "no_private"


def test_retiring_moves_the_files_and_deletes_nothing(home, monkeypatch):
    monkeypatch.setattr(K, "account_and_host", lambda: ("alice", "box"))
    put(home, "k", private(ed()))
    put(home, "k.pub", pub(ed()), 0o644)
    put(home, "k-cert.pub", "ssh-ed25519-cert-v01@openssh.com AAAA\n", 0o644)
    K.record_key(home, one(home, "k"), "git", when="2026-12-04T10:00:00+01:00")
    target = K.retire(home, one(home, "k"), "2026-12-04")
    assert target == home / ".ssh" / "retired" / "2026-12-04"
    assert sorted(p.name for p in target.iterdir()) == ["k", "k-cert.pub", "k.pub"]
    assert (target / "k").read_text() == private(ed()) and target.stat().st_mode & 0o777 == 0o700
    assert K.keys(home, agent=False).keys == []
    entry = K.read_registry(home)[0][K.fingerprint(ed())]
    assert entry["retired_to"] == str(target) and entry["retired"]


def test_retiring_never_overwrites_a_file_already_retired(home):
    put(home, "k", private(ed(1)))
    (home / ".ssh" / "retired" / "2026-12-04").mkdir(parents=True)
    (home / ".ssh" / "retired" / "2026-12-04" / "k").write_text("before")
    with pytest.raises(K.SshKeyError) as exc:
        K.retire(home, one(home, "k"), "2026-12-04")
    assert exc.value.key == "retired_taken"
    assert (home / ".ssh" / "retired" / "2026-12-04" / "k").read_text() == "before"
    assert (home / ".ssh" / "k").exists()


# --- the keys allowed into this account (step 5) -----------------------------------------------

def test_an_authorized_keys_line_its_options_quoted_spaces_and_all():
    line = 'from="192.0.2.0/24",command="echo \\"a, b\\"",no-pty ' + pub(ed(), "deploy box").strip()
    e = K.parse_allowed(line, 3)
    assert e.line == 3 and e.options == ['from="192.0.2.0/24"', 'command="echo \\"a, b\\""', "no-pty"]
    assert e.blob == ed() and e.comment == "deploy box" and e.fingerprint == K.fingerprint(ed())
    assert K.parse_allowed(pub(ed())).options == []
    assert K.parse_allowed("# a comment") is None and K.parse_allowed("   ") is None
    bad = K.parse_allowed("garbage line", 4)
    assert bad is not None and bad.blob == b"" and bad.raw == "garbage line"


def test_the_lines_of_the_file_and_how_it_was_read(home):
    assert K.allowed(home) == ([], "absent")
    put(home, "authorized_keys", "# head\n" + pub(ed(1)) + "garbage\n" + 'restrict ' + pub(ed(2)))
    entries, state = K.allowed(home)
    assert state == "read" and [e.line for e in entries] == [2, 3, 4] and entries[2].options == ["restrict"]


def test_a_key_is_added_once_at_the_end():
    assert K.added_text(b"", pub(ed(1))) == pub(ed(1)).encode()
    assert K.added_text(b"# x", "restrict " + pub(ed(2))) == ("# x\nrestrict " + pub(ed(2))).encode()
    for bad, why in (("not a key", "not_a_key"), ("# " + pub(ed(1)), "not_a_key")):
        with pytest.raises(K.SshKeyError) as exc:
            K.added_text(b"", bad)
        assert exc.value.key == why
    with pytest.raises(K.SshKeyError) as exc:
        K.added_text(("# x\n" + pub(ed(1))).encode(), 'from="192.0.2.1" ' + pub(ed(1)))
    assert exc.value.key == "already_allowed" and exc.value.vars == {"line": "2"}


def test_a_line_is_removed_only_while_it_holds_the_key_shown():
    text = ("# x\n" + pub(ed(1)) + pub(ed(2))).encode()
    assert K.removed_text(text, 2, ed(1)) == ("# x\n" + pub(ed(2))).encode()
    for number in (3, 9, 0):
        with pytest.raises(K.SshKeyError) as exc:
            K.removed_text(text, number, ed(1))
        assert exc.value.key == "line_moved"


# --- this host's keys (step 6) -----------------------------------------------------------------

def test_the_host_s_keys_their_public_parts_read(tmp_path):
    (tmp_path / "ssh_host_ed25519_key").write_text("")
    (tmp_path / "ssh_host_ed25519_key").chmod(0)                     # root's: not readable here
    (tmp_path / "ssh_host_ed25519_key.pub").write_text(pub(ed(), "root@box"))
    (tmp_path / "ssh_host_rsa_key.pub").write_text(pub(rsa()))
    (tmp_path / "sshd_config").write_text("Port 22\n")
    (tmp_path / "moduli").write_text("x\n")
    (tmp_path / "user_ca").write_text(private(ed(4)))              # a CA kept here is not a host key
    (tmp_path / "user_ca.pub").write_text(pub(ed(4)))
    keys, state = K.host_keys(tmp_path)
    assert state == "read" and [k.name for k in keys] == ["ssh_host_ed25519_key", "ssh_host_rsa_key"]
    assert keys[0].fingerprint == K.fingerprint(ed()) and keys[0].private and keys[0].passphrase is None
    assert keys[1].private is None and keys[1].bits == 3072


def test_no_test_reads_the_host_s_etc_ssh():
    assert K.host_keys() == ([], "absent")


def test_the_host_key_sheet_says_what_it_does_not_read(en, tmp_path):
    (tmp_path / "ssh_host_rsa_key.pub").write_text(pub(rsa()))
    shown = "\n".join(x for x, _ in S.host_sheet(en, K.host_keys(tmp_path)[0][0]))
    assert "RSA, 3072 bits" in shown and "No private key of this name beside it" in shown
    assert "Not measured: which of these keys sshd offers" in shown
