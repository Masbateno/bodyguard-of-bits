"""v0.58.0 (user, 21 December 2026) — bob --manage-config: delete configuration
drop-ins from disk, chosen in the list (pick, many), a restorable copy of each
kept first. APT sources (/etc/apt/sources.list.d) and ssh drop-ins
(/etc/ssh/sshd_config.d, /etc/ssh/ssh_config.d).

What these tests hold:

- :func:`config_files.is_deletable_file` accepts only a drop-in that is root's
  (not the caller's own), in a known drop-in directory of its tool, with a
  known suffix — an apt ``*.list`` / ``*.sources`` under
  ``sources.list.d``, or an ssh ``*.conf`` under ``sshd_config.d`` /
  ``ssh_config.d`` — never a main file, a preferences/apt.conf file, a wrong
  suffix, a file outside the drop-in folder, or another tool's file;
- :func:`config_files.remove_config_file` keeps a restorable copy, then unlinks
  the file, and writes the deletion to the journal (the digest, never the text);
- it refuses a path BOB does not list, a main file, an unsafe path (a tree not
  root's alone), and a caller whose sudo does not grant everything;
- the unlink removes a symlink entry, never the file it points to;
- the APT Sources screen and the ssh Files screen both offer the deletion.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from bob import config_files as C
from bob import i18n
from bob import journals as J


@pytest.fixture(autouse=True)
def _english(monkeypatch):
    before = i18n.current_lang()
    i18n.init("en")
    # Esc is one key to the fake screen, not peeked for an escape sequence.
    monkeypatch.setattr("bob.tui._keys.complete_escape", lambda s, c, ch: ch)
    yield
    i18n.init(before)


def t(key, **kw):
    return i18n.t(key, **kw)


@pytest.fixture
def apt(monkeypatch, tmp_path):
    """BOB as root for an /etc/apt in *tmp_path*: a main sources.list, two
    drop-ins (a .list and a .sources), the full-sudo gate satisfied."""
    monkeypatch.setattr(C, "_root", lambda: True)
    monkeypatch.setattr(C, "safe_path", lambda p: True)
    monkeypatch.setattr(C, "_require_caller_full_sudo", lambda: None)
    monkeypatch.setattr(C.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.delenv("SUDO_USER", raising=False)
    monkeypatch.delenv("DOAS_USER", raising=False)
    root = tmp_path / "etc" / "apt"
    (root / "sources.list.d").mkdir(parents=True)
    (root / "preferences.d").mkdir()
    (root / "apt.conf.d").mkdir()
    (root / "sources.list").write_text("# main\n")
    (root / "sources.list.d" / "a.list").write_text("deb http://a.example/ noble main\n")
    (root / "sources.list.d" / "b.sources").write_text("Types: deb\nURIs: http://b.example/\nSuites: noble\n")
    monkeypatch.setattr(C, "_APT_LIST", root / "sources.list")
    monkeypatch.setattr(C, "_APT_PARTS", root / "sources.list.d")
    monkeypatch.setattr(C, "_APT_PREFS", root / "preferences")
    monkeypatch.setattr(C, "_APT_PREFS_D", root / "preferences.d")
    monkeypatch.setattr(C, "_APT_CONF", root / "apt.conf")
    monkeypatch.setattr(C, "_APT_CONF_D", root / "apt.conf.d")
    return root


@pytest.fixture
def ssh(monkeypatch, tmp_path):
    """BOB as root for an /etc/ssh in *tmp_path*: sshd_config and ssh_config,
    a drop-in under each, the full-sudo gate satisfied. ``files('ssh')`` is
    stubbed to list them — the Include parsing and ~/.ssh probing are not what
    these tests are about."""
    monkeypatch.setattr(C, "_root", lambda: True)
    monkeypatch.setattr(C, "safe_path", lambda p: True)
    monkeypatch.setattr(C, "_require_caller_full_sudo", lambda: None)
    monkeypatch.delenv("SUDO_USER", raising=False)
    monkeypatch.delenv("DOAS_USER", raising=False)
    root = tmp_path / "etc" / "ssh"
    (root / "sshd_config.d").mkdir(parents=True)
    (root / "ssh_config.d").mkdir()
    (root / "sshd_config").write_text("# main sshd\n")
    (root / "ssh_config").write_text("# main client\n")
    (root / "sshd_config.d" / "10-bob.conf").write_text("PermitRootLogin no\n")
    (root / "ssh_config.d" / "20-bob.conf").write_text("HashKnownHosts yes\n")
    monkeypatch.setattr(C, "_SSHD_CONFIG", root / "sshd_config")
    monkeypatch.setattr(C, "_SSH_CONFIG", root / "ssh_config")
    monkeypatch.setattr(C, "_SSHD_CONFIG_D", root / "sshd_config.d")
    monkeypatch.setattr(C, "_SSH_CONFIG_D", root / "ssh_config.d")
    listing = [
        C.File("ssh", root / "sshd_config", "main", "sshd", state="readable"),
        C.File("ssh", root / "sshd_config.d" / "10-bob.conf", "include", "sshd", state="readable"),
        C.File("ssh", root / "ssh_config", "client", "ssh", state="readable"),
        C.File("ssh", root / "ssh_config.d" / "20-bob.conf", "client_include", "ssh", state="readable"),
    ]
    monkeypatch.setattr(C, "files", lambda tool, settings=None: list(listing) if tool == "ssh" else [])
    return root


def _listed(name: str) -> "C.File":
    return next(f for f in C.files("sources") if f.path.name == name)


def events():
    return [e.data for e in J.load("admin").events if e.kind == "config_file"]


# --- the predicate: apt sources -----------------------------------------------------------------

def test_a_drop_in_list_and_sources_file_is_deletable(apt):
    assert C.is_deletable_file(_listed("a.list")) is True
    assert C.is_deletable_file(_listed("b.sources")) is True


def test_the_main_sources_list_is_never_deletable(apt):
    main = next(f for f in C.files("sources") if f.path == apt / "sources.list")
    assert C.is_deletable_file(main) is False


def test_a_preferences_or_apt_conf_file_is_not_a_source(apt):
    (apt / "preferences.d" / "pin").write_text("Package: *\nPin: release a=noble\nPin-Priority: 500\n")
    (apt / "apt.conf.d" / "90bob").write_text('APT::Get::Assume-Yes "false";\n')
    for f in C.files("sources"):
        if f.kind in ("apt_prefs", "apt_conf"):
            assert C.is_deletable_file(f) is False


def test_a_wrong_suffix_in_the_drop_in_folder_is_not_deletable(apt, monkeypatch):
    f = C.File("sources", apt / "sources.list.d" / "note.txt", "system", "apt_sources")
    assert C.is_deletable_file(f) is False


def test_a_file_outside_the_drop_in_folder_is_not_deletable(apt):
    f = C.File("sources", apt / "other.list", "system", "apt_sources")
    assert C.is_deletable_file(f) is False


def test_the_callers_own_file_is_not_deletable(apt):
    f = C.File("sources", apt / "sources.list.d" / "a.list", "system", "apt_sources", own=True)
    assert C.is_deletable_file(f) is False


def test_another_tools_file_is_not_deletable(apt):
    f = C.File("bashrc", apt / "sources.list.d" / "a.list", "system", "apt_sources")
    assert C.is_deletable_file(f) is False


# --- the predicate: ssh drop-ins ----------------------------------------------------------------

def test_an_ssh_drop_in_conf_is_deletable(ssh):
    dropins = [f for f in C.files("ssh") if f.path.suffix == ".conf"]
    assert dropins and all(C.is_deletable_file(f) is True for f in dropins)


def test_an_ssh_main_config_is_never_deletable(ssh):
    mains = [f for f in C.files("ssh") if f.role in ("main", "client")]
    assert mains and all(C.is_deletable_file(f) is False for f in mains)


def test_an_ssh_file_with_the_wrong_suffix_is_not_deletable(ssh):
    f = C.File("ssh", ssh / "sshd_config.d" / "note.txt", "include", "sshd")
    assert C.is_deletable_file(f) is False


# --- the deletion: apt --------------------------------------------------------------------------

def test_a_drop_in_is_deleted_and_a_restorable_copy_kept_first(apt):
    target = apt / "sources.list.d" / "a.list"
    out = C.remove_config_file("sources", str(target), t)
    assert out.kind == "deleted"
    assert not target.exists()                       # gone from disk
    assert (apt / "sources.list.d" / "b.sources").exists()   # the others untouched
    kept = C.copies(C.File("sources", target, "system", "apt_sources", state="absent"))
    assert len(kept) == 1 and kept[0].op == "delete"
    assert kept[0].path.read_bytes() == b"deb http://a.example/ noble main\n"


def test_the_deletion_is_written_to_the_journal_as_a_digest(apt):
    target = apt / "sources.list.d" / "a.list"
    out = C.remove_config_file("sources", str(target), t)
    [ev] = [e for e in events() if e["op"] == "delete"]
    assert ev["path"] == str(target) and ev["before"] == C.digest(b"deb http://a.example/ noble main\n")
    assert ev["copy"] == out.copy
    assert "a.example" not in J.path("admin").read_text()        # the digest, never the text


def test_no_copy_kept_when_the_number_to_keep_is_zero(apt, monkeypatch):
    monkeypatch.setattr(C, "load_settings", lambda: C.Settings(copies=0))
    target = apt / "sources.list.d" / "b.sources"
    out = C.remove_config_file("sources", str(target), t)
    assert out.kind == "deleted" and out.copy == "" and not target.exists()


def test_an_eviction_is_journaled_even_when_the_unlink_fails(apt, monkeypatch):
    """B-120: an old copy _keep_copy evicts is gone from disk before the unlink;
    a unlink that then fails must not leave that eviction unjournaled."""
    target = apt / "sources.list.d" / "a.list"
    monkeypatch.setattr(C, "_keep_copy",
                        lambda f, text, op, by, keep, home=None: ("copy", ["old-copy"]))
    monkeypatch.setattr(C, "_unlink_file",
                        lambda path: (_ for _ in ()).throw(OSError("boom")))
    out = C.remove_config_file("sources", str(target), t)
    assert out.kind == "failed"
    evicted = [e for e in events() if e["op"] == "copy_removed"]
    assert evicted and all(e["copy"] == "old-copy" for e in evicted)


# --- the deletion: ssh --------------------------------------------------------------------------

def test_an_ssh_drop_in_is_deleted_and_a_restorable_copy_kept_first(ssh):
    target = ssh / "sshd_config.d" / "10-bob.conf"
    out = C.remove_config_file("ssh", str(target), t)
    assert out.kind == "deleted"
    assert not target.exists()                       # gone from disk
    assert (ssh / "sshd_config").exists()            # the main sshd_config untouched
    assert out.copy                                  # a restorable copy was kept first


def test_the_main_sshd_config_is_refused(ssh):
    with pytest.raises(C.ConfigError) as exc:
        C.remove_config_file("ssh", str(ssh / "sshd_config"), t)
    assert exc.value.key == "not_deletable"
    assert (ssh / "sshd_config").exists()            # never touched


# --- the refusals -------------------------------------------------------------------------------

def test_a_path_bob_does_not_list_is_refused(apt):
    with pytest.raises(C.ConfigError) as exc:
        C.remove_config_file("sources", str(apt / "sources.list.d" / "ghost.list"), t)
    assert exc.value.key == "not_listed"


def test_the_main_sources_list_is_refused(apt):
    with pytest.raises(C.ConfigError) as exc:
        C.remove_config_file("sources", str(apt / "sources.list"), t)
    assert exc.value.key == "not_deletable"
    assert (apt / "sources.list").exists()           # never touched


def test_an_unsafe_path_is_refused(apt, monkeypatch):
    monkeypatch.setattr(C, "safe_path", lambda p: False)
    target = apt / "sources.list.d" / "a.list"
    with pytest.raises(C.ConfigError) as exc:
        C.remove_config_file("sources", str(target), t)
    assert exc.value.key == "unsafe_path"
    assert target.exists()                           # never deleted


def test_a_caller_without_full_sudo_is_refused(apt, monkeypatch):
    monkeypatch.setattr(C, "_require_caller_full_sudo",
                        lambda: (_ for _ in ()).throw(C.ConfigError("needs_full_sudo", account="limited", tool="sudo")))
    target = apt / "sources.list.d" / "a.list"
    with pytest.raises(C.ConfigError) as exc:
        C.remove_config_file("sources", str(target), t)
    assert exc.value.key == "needs_full_sudo"
    assert target.exists()


# --- the unlink does not follow a symlink -------------------------------------------------------

def test_unlink_source_removes_the_link_not_its_target(tmp_path):
    d = tmp_path / "sources.list.d"
    d.mkdir()
    target = tmp_path / "real.list"
    target.write_text("deb http://real.example/ noble main\n")
    link = d / "x.list"
    os.symlink(target, link)
    C._unlink_file(link)
    assert not link.exists() and not link.is_symlink()
    assert target.exists()                           # the file it pointed to stays


# --- the screen: the drop-ins chosen in the list (pick, many) -----------------------------------

from tests.test_v0450_masters_screen import ENTER, ESC, _Curses, _Screen, keys  # noqa: E402


def _targets(apt):
    from bob import config_files as _C
    return [f for f in _C.files("sources") if _C.is_deletable_file(f)]


def test_the_screen_marks_a_drop_in_and_deletes_it(apt):
    from bob.tui import config as CFG
    first = _targets(apt)[0].path
    scr = _Screen(keys(" ", ENTER, "y"))             # mark the first row, take it, confirm
    status = CFG._delete_files(scr, _Curses, t, False, "sources", C.files("sources"))
    assert not first.exists()
    assert "1" in status                             # "1 configuration file(s) deleted."
    others = [f.path for f in _targets(apt)]
    assert first not in others and others             # the rest still listed


def test_the_ssh_files_screen_marks_a_drop_in_and_deletes_it(ssh):
    from bob.tui import config as CFG
    target = ssh / "sshd_config.d" / "10-bob.conf"
    scr = _Screen(keys(" ", ENTER, "y"))             # mark the first deletable row, take it, confirm
    status = CFG._delete_files(scr, _Curses, t, False, "ssh", C.files("ssh"))
    assert not target.exists()
    assert "1" in status
    assert (ssh / "sshd_config").exists()            # the main sshd_config left alone


def test_the_screen_esc_deletes_nothing(apt):
    from bob.tui import config as CFG
    scr = _Screen(keys(ESC))
    status = CFG._delete_files(scr, _Curses, t, False, "sources", C.files("sources"))
    assert status == ""
    assert (apt / "sources.list.d" / "a.list").exists()
    assert (apt / "sources.list.d" / "b.sources").exists()


def test_the_screen_declining_the_confirmation_deletes_nothing(apt):
    from bob.tui import config as CFG
    scr = _Screen(keys(" ", ENTER, "n"))
    status = CFG._delete_files(scr, _Curses, t, False, "sources", C.files("sources"))
    assert status == ""
    assert (apt / "sources.list.d" / "a.list").exists()
    assert (apt / "sources.list.d" / "b.sources").exists()


def test_the_screen_says_so_when_nothing_can_be_deleted(apt):
    (apt / "sources.list.d" / "a.list").unlink()
    (apt / "sources.list.d" / "b.sources").unlink()
    from bob.tui import config as CFG
    status = CFG._delete_files(None, _Curses, t, False, "sources", C.files("sources"))
    assert status and t("config_ui.no_file_to_delete").split(" —")[0] in status
