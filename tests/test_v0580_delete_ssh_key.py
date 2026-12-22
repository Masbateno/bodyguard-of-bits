"""v0.58.0 (user, 21 December 2026) — bob --manage-config › SSH › Your keys:
delete keys from ~/.ssh, chosen in the list (pick, many), a restorable copy of
each kept first in ~/.ssh/retired/<day>/. Retire (on a key's sheet) stays, the
reversible way out.

What these tests hold:

- :func:`ssh_keys.delete` copies the private and .pub first, then unlinks the
  key's files (private, .pub, -cert.pub) through a descriptor of their folder,
  and drops the key's register entry;
- without the copy requested, nothing is kept; a key with no files is refused;
- the screen marks keys and deletes them, Esc or a declined confirmation keeps
  them, and an empty folder offers nothing.
"""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pytest

from bob import config_files as C
from bob import ssh_keys as K
from tests.test_v0450_config_screen import _english, run  # noqa: F401 — the screen's fixture and driver
from tests.test_v0450_masters_screen import ENTER, ESC, _Screen, keys
from tests.test_v0470_ssh_keys import ed, private, pub


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".ssh").mkdir(mode=0o700, parents=True)
    monkeypatch.setattr(K, "_home", lambda: home)
    return home


def _one_key(home: Path, name: str = "id_ed25519") -> None:
    (home / ".ssh" / name).write_text(private(ed()))
    (home / ".ssh" / (name + ".pub")).write_text(pub(ed(), "git — a@example.invalid"))


def _retired(home: Path) -> Path:
    return home / ".ssh" / "retired" / date.today().isoformat()


# --- the backend --------------------------------------------------------------------------------

def test_delete_unlinks_the_files_and_keeps_a_restorable_copy_first(home):
    _one_key(home)
    key = next(k for k in K.keys(home, agent=False).keys if k.name == "id_ed25519")
    kept = K.delete(home, key)
    assert not (home / ".ssh" / "id_ed25519").exists()
    assert not (home / ".ssh" / "id_ed25519.pub").exists()
    assert len(kept) == 2 and all(p.parent == _retired(home) for p in kept)
    assert all(p.exists() for p in kept)             # the copy is restorable


def test_delete_keeps_a_restorable_copy_of_the_certificate_too(home):
    """F-DEL-3: delete unlinks the -cert.pub as well, so it is copied too —
    safety_copy backed up only the private and .pub before v0.58.0."""
    _one_key(home)
    (home / ".ssh" / "id_ed25519-cert.pub").write_text(pub(ed(), "cert — a@example.invalid") + "\n")
    key = next(k for k in K.keys(home, agent=False).keys if k.name == "id_ed25519")
    assert key.certificate is not None
    kept = K.delete(home, key)
    assert not (home / ".ssh" / "id_ed25519-cert.pub").exists()
    assert len(kept) == 3 and all(p.exists() for p in kept)
    assert any("id_ed25519-cert.pub.before-delete-" in p.name for p in kept)


def test_delete_without_a_copy_keeps_nothing(home):
    _one_key(home)
    key = next(k for k in K.keys(home, agent=False).keys if k.name == "id_ed25519")
    kept = K.delete(home, key, copy=False)
    assert kept == [] and not (home / ".ssh" / "id_ed25519").exists()
    assert not _retired(home).exists()


def test_delete_a_key_with_no_files_is_refused(home):
    with pytest.raises(K.SshKeyError) as exc:
        K.delete(home, K.Key("ghost"))
    assert exc.value.key == "nothing_to_delete"


def test_delete_drops_the_register_entry(home):
    _one_key(home)
    fp = K.fingerprint(ed())
    reg = K.registry_path(home)
    reg.parent.mkdir(parents=True, exist_ok=True)
    reg.write_text(json.dumps({"keys": {fp: {"created": "2026-12-21T00:00:00+00:00",
                                             "account": "a", "host": "h", "usage": "git"}}}))
    key = next(k for k in K.keys(home, agent=False).keys if k.name == "id_ed25519")
    assert key.record is not None                    # the register names it
    K.delete(home, key)
    assert K.fingerprint(ed()) not in K.read_registry(home)[0]


def test_delete_unlink_does_not_follow_a_symlink(home):
    target = home / "real_key"
    target.write_text(private(ed()))
    link = home / ".ssh" / "id_ed25519"
    link.symlink_to(target)
    key = K.Key("id_ed25519", private=K._facts(link))
    K.delete(home, key, copy=False)
    assert not link.exists() and not link.is_symlink()
    assert target.exists()                           # the file it pointed to stays


# --- the screen ---------------------------------------------------------------------------------

def test_the_keys_screen_marks_a_key_and_deletes_it(home):
    _one_key(home)
    scr = run("1", "2", "d", " ", ENTER, "y", ESC, ESC, "q")
    assert not (home / ".ssh" / "id_ed25519").exists()
    assert not (home / ".ssh" / "id_ed25519.pub").exists()
    assert _retired(home).exists() and any(_retired(home).iterdir())    # a copy kept
    assert any("deleted" in f for f in scr.frames)


def test_the_keys_screen_esc_deletes_nothing(home):
    _one_key(home)
    run("1", "2", "d", ESC, ESC, ESC, "q")
    assert (home / ".ssh" / "id_ed25519").exists()
    assert not _retired(home).exists()


def test_the_keys_screen_declining_the_confirmation_deletes_nothing(home):
    _one_key(home)
    run("1", "2", "d", " ", ENTER, "n", ESC, ESC, "q")
    assert (home / ".ssh" / "id_ed25519").exists()


def test_delete_keys_says_so_when_there_is_nothing(home):
    from bob.tui import ssh_keys as UI
    from tests.test_v0450_config_screen import t
    panel = K.Panel([], "read", "not_asked", "absent")
    status = UI._delete_keys(None, None, t, False, panel, home)
    assert status and t("ssh_keys_ui.no_key_to_delete").split(" —")[0] in status


# --- host keys (root, served) -------------------------------------------------------------------

@pytest.fixture
def hostssh(monkeypatch, tmp_path):
    """BOB as root for an /etc/ssh in *tmp_path*: two host keys (ed25519, rsa),
    the full-sudo gate satisfied, a disposable home so files('ssh') lists no
    noise of the caller's own."""
    import bob.sysinfo as SI
    monkeypatch.setattr(C, "_root", lambda: True)
    monkeypatch.setattr(C, "safe_path", lambda p: True)
    monkeypatch.setattr(C, "_require_caller_full_sudo", lambda: None)
    monkeypatch.delenv("SUDO_USER", raising=False)
    monkeypatch.delenv("DOAS_USER", raising=False)
    home = tmp_path / "home"
    (home / ".ssh").mkdir(mode=0o700, parents=True)
    monkeypatch.setattr(SI, "get_user_home", lambda: home)
    etc = tmp_path / "etc" / "ssh"
    etc.mkdir(parents=True, exist_ok=True)
    for algo in ("ed25519", "rsa"):
        (etc / f"ssh_host_{algo}_key").write_text(f"PRIVATE-{algo}\n")
        (etc / f"ssh_host_{algo}_key.pub").write_text(f"ssh-{algo} AAAAhost host@example.invalid\n")
    monkeypatch.setattr(C, "_SSH_DIR", etc)
    monkeypatch.setattr(K, "HOST_DIR", etc)
    return etc


def test_a_host_key_is_deletable_only_by_its_ssh_host_name(hostssh):
    assert C.is_deletable_host_key("ssh_host_ed25519_key") is True
    assert C.is_deletable_host_key("ssh_host_dsa_key") is False     # not present
    assert C.is_deletable_host_key("id_ed25519") is False           # not a host key name


def test_removing_a_host_key_deletes_its_pair_and_keeps_a_copy(hostssh):
    out = C.remove_host_key("ssh_host_ed25519_key", t_en())
    assert out.kind == "deleted"
    assert not (hostssh / "ssh_host_ed25519_key").exists()
    assert not (hostssh / "ssh_host_ed25519_key.pub").exists()
    assert (hostssh / "ssh_host_rsa_key").exists()                  # the other pair untouched
    kept = C.copies(C.File("ssh", hostssh / "ssh_host_ed25519_key", "host_private", "private", state="absent"))
    assert kept and kept[0].op == "delete"                          # a restorable copy of the private


def test_a_name_that_is_not_a_host_key_is_refused(hostssh):
    with pytest.raises(C.ConfigError) as exc:
        C.remove_host_key("../etc/passwd", t_en())
    assert exc.value.key == "not_a_host_key"


def test_an_unlisted_host_key_is_refused(hostssh):
    with pytest.raises(C.ConfigError) as exc:
        C.remove_host_key("ssh_host_dsa_key", t_en())
    assert exc.value.key == "not_listed"


def test_a_host_key_without_full_sudo_is_refused(hostssh, monkeypatch):
    monkeypatch.setattr(C, "_require_caller_full_sudo",
                        lambda: (_ for _ in ()).throw(C.ConfigError("needs_full_sudo", account="limited", tool="sudo")))
    with pytest.raises(C.ConfigError) as exc:
        C.remove_host_key("ssh_host_ed25519_key", t_en())
    assert exc.value.key == "needs_full_sudo"
    assert (hostssh / "ssh_host_ed25519_key").exists()              # never touched


def test_a_host_key_on_an_unsafe_path_is_refused(hostssh, monkeypatch):
    monkeypatch.setattr(C, "safe_path", lambda p: False)
    with pytest.raises(C.ConfigError) as exc:
        C.remove_host_key("ssh_host_ed25519_key", t_en())
    assert exc.value.key == "unsafe_path"
    assert (hostssh / "ssh_host_ed25519_key").exists()


def test_the_host_screen_marks_a_key_and_deletes_it(hostssh):
    scr = run("1", "4", "d", " ", ENTER, "y", ESC, ESC, "q")
    assert not (hostssh / "ssh_host_ed25519_key").exists()
    assert not (hostssh / "ssh_host_ed25519_key.pub").exists()
    assert any("host key" in f for f in scr.frames)


def test_an_eviction_is_journaled_even_when_an_unlink_fails_mid_group(hostssh, monkeypatch):
    """B-120: an old copy _keep_copy evicts is gone from disk before any unlink;
    a unlink that fails mid-group must not leave that eviction unjournaled."""
    from bob import journals
    events: list = []
    monkeypatch.setattr(journals, "record", lambda *a, **k: events.append(k))
    # _keep_copy reports one old copy evicted per file of the group.
    monkeypatch.setattr(C, "_keep_copy",
                        lambda f, text, op, by, keep, home=None: ("copy", ["old-copy"]))
    monkeypatch.setattr(C, "_unlink_file",
                        lambda path: (_ for _ in ()).throw(OSError("boom")))  # fail at once
    out = C.remove_host_key("ssh_host_ed25519_key", t_en())
    assert out.kind == "failed"
    evicted = [k for k in events if k.get("op") == "copy_removed"]
    assert evicted and all(e["copy"] == "old-copy" for e in evicted)


def t_en():
    from tests.test_v0450_config_screen import t
    return t
