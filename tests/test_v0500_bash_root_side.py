"""v0.50.0 (B-077) — root's side of bash's assisted edit (bob/config_files.py):
BOB's own file for every account, /etc/profile.d/bob.sh, listed even absent,
made by root (0644, never over an object that appeared at its path), and a
bash file written in this session given its former text back at once — the
file BOB made removed — when a new shell no longer starts."""

from __future__ import annotations

import os

import pytest

from bob import config_files as C


@pytest.fixture
def etc(monkeypatch, tmp_path):
    d = tmp_path / "etc"
    (d / "profile.d").mkdir(parents=True)
    monkeypatch.setattr(C, "_BASHRC_SYSTEM", (d / "bash.bashrc",))
    monkeypatch.setattr(C, "_PROFILE", d / "profile")
    monkeypatch.setattr(C, "_PROFILE_D", d / "profile.d")
    monkeypatch.setattr(C, "_BASH_LOGOUT", (d / "bash.bash_logout",))
    monkeypatch.setattr("bob.sysinfo.get_user_home", lambda: tmp_path / "home")
    monkeypatch.setattr(C, "_root", lambda: True)
    monkeypatch.setattr(C, "safe_path", lambda p: True)
    monkeypatch.setattr(C, "_checker", lambda kind: None)
    monkeypatch.setattr(C, "_run", lambda argv, *, err_only=False: (0, ""))
    monkeypatch.setattr("bob.team.gate", lambda *a, **k: True)
    monkeypatch.setattr(C, "_LAST_WRITE", {})
    monkeypatch.setattr(C, "_CREATED", set())
    (tmp_path / "home").mkdir()
    return d


def bob_file():
    return next(f for f in C.files("bashrc") if f.role == "bob")


def write(f, text: str):
    def editor(argv):
        with open(argv[-1], "w") as fh:
            fh.write(text)
        return 0
    return C.edit(f, lambda k, **kw: k, run_editor=editor)


def test_bob_s_file_is_listed_absent_in_the_system_s_group(etc):
    f = bob_file()
    assert f.path == etc / "profile.d" / "bob.sh" and f.state == "absent" and f.kind == "profile"
    assert C.group_of(f) == "bash_system"
    # Once made, it is listed once, as BOB's — never again as a profile.d file.
    (etc / "profile.d" / "bob.sh").write_text("umask 027\n")
    (etc / "profile.d" / "a.sh").write_text("\n")
    listed = [(g.path.name, g.role) for g in C.files("bashrc") if g.path.parent == etc / "profile.d"]
    assert listed == [("a.sh", "system"), ("bob.sh", "bob")]


def test_root_makes_bob_s_file_root_s_and_0644(etc):
    out = write(bob_file(), "umask 027\n")
    path = etc / "profile.d" / "bob.sh"
    assert out.kind == "written" and path.read_text() == "umask 027\n"
    assert oct(path.stat().st_mode & 0o777) == "0o644"
    assert str(path) in C._CREATED and C._LAST_WRITE[str(path)][1] == b""
    assert not out.copy           # nothing to keep: it did not exist


def test_an_object_that_appeared_at_its_path_is_never_overwritten(etc, monkeypatch):
    f = bob_file()
    path = etc / "profile.d" / "bob.sh"

    def editor(argv):
        path.write_text("someone else's\n")       # made meanwhile
        with open(argv[-1], "w") as fh:
            fh.write("umask 027\n")
        return 0
    out = C.edit(f, lambda k, **kw: k, run_editor=editor)
    assert out.kind == "changed" and path.read_text() == "someone else's\n"


def test_another_absent_system_file_is_still_not_made(etc):
    f = next(g for g in C.files("bashrc") if g.path.name == "bash.bashrc")
    with pytest.raises(C.ConfigError) as exc:
        write(f, "x\n")
    assert exc.value.key == "unreadable"


def test_the_file_bob_made_is_removed_when_given_back(etc):
    write(bob_file(), "umask 027\n")
    path = str(etc / "profile.d" / "bob.sh")
    assert C.give_back_written("bashrc", path) == "done"
    assert not os.path.exists(path)
    # Taken once: a second call has nothing to give back.
    with pytest.raises(ValueError):
        C.give_back_written("bashrc", path)


def test_a_file_changed_after_bob_s_write_is_left_as_it_is(etc):
    write(bob_file(), "umask 027\n")
    path = etc / "profile.d" / "bob.sh"
    path.write_text("changed since\n")
    assert C.give_back_written("bashrc", str(path)) == "skipped"
    assert path.read_text() == "changed since\n"


def test_an_existing_file_gets_its_former_text_back(etc):
    rc = etc / "bash.bashrc"
    rc.write_text("HISTSIZE=1\n")
    f = next(g for g in C.files("bashrc") if g.path == rc)
    write(f, "HISTSIZE=2\n")
    assert C.give_back_written("bashrc", str(rc)) == "done"
    assert rc.read_text() == "HISTSIZE=1\n"


def test_only_a_bash_file_written_in_this_session(etc):
    with pytest.raises(ValueError):
        C.give_back_written("bashrc", str(etc / "profile"))
    C._LAST_WRITE["/etc/ssh/sshd_config"] = ("ssh", b"x", "d")
    with pytest.raises(ValueError):
        C.give_back_written("bashrc", "/etc/ssh/sshd_config")
    with pytest.raises(ValueError):
        C.give_back_written("ssh", "/etc/ssh/sshd_config")


def test_the_give_back_is_asked_of_root_by_name_with_its_checks():
    from bob import _collector
    op = _collector._SCREENS["config_files.give_back_written"]
    assert op.dialog
    assert op.kwargs["tool"]("bashrc") and not op.kwargs["tool"]("nosuch")
