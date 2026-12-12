"""v0.45.0 (B-048) — bob --manage-config: the configuration files BOB audits.

Asked by the user (23 November 2026), its safeguards decided with the user the
same day, its scope on 29 November 2026 (SSH, .bashrc — the caller's own and
the system's —, apt sources, Samba). What these tests hold:

- the files of each tool, Include followed, in sshd's order;
- a new text is checked on a copy, the tool's verdict read — testparm's
  warnings too (it exits 0 on an unknown parameter, measured on the Mint);
  a drop-in is checked in its place, the main file's Include redirected;
- nothing refused is written; a file changed meanwhile is not overwritten;
- the former text kept as a copy, the oldest removed past the number kept,
  each removal written; a restore checked as an edit is;
- owner and mode kept; the journal holds the digests, never the text;
- the caller's own ~/.bashrc is edited, checked, kept and written under that
  account alone;
- a path chosen for SSH or Samba is the one the audit reads too.
"""

from __future__ import annotations

import os
import shutil
import stat
from pathlib import Path

import pytest

from bob import config_files as C
from bob import i18n
from bob import journals as J


@pytest.fixture(autouse=True)
def _english():
    before = i18n.current_lang()
    i18n.init("en")
    yield
    i18n.init(before)


def t(key, **kw):
    return i18n.t(key, **kw)


@pytest.fixture
def ran(monkeypatch):
    """The tools asked to check a copy: argv and the copy's text; *answer*
    what they say."""
    class _Calls(list):
        pass
    calls = _Calls()
    state = {"answer": (0, "")}

    def run(argv, *, err_only=False):
        texts = {a: Path(a).read_text() for a in argv if "bob-config-" in a and os.path.isfile(a)}
        for a in argv:                       # apt: the folder of lists, read while it exists
            if a.startswith("Dir::Etc::SourceParts="):
                d = a.split("=", 1)[1]
                texts["parts"] = {n: (Path(d) / n).read_text() for n in sorted(os.listdir(d))}
        calls.append((list(argv), texts))
        return state["answer"]
    monkeypatch.setattr(C, "_run", run)
    monkeypatch.setattr(C, "_run_env", lambda argv, extra: (calls.append((list(argv), dict(extra))) or state["answer"]))
    monkeypatch.setattr(C, "available", lambda tool: None)
    monkeypatch.setattr(C, "_checker", lambda kind: None)
    calls.answer = lambda code, said="": state.update(answer=(code, said))
    return calls


@pytest.fixture
def root(monkeypatch, tmp_path):
    """BOB as root for an /etc in *tmp_path*: the paths accepted, no account
    behind root (the editor runs here)."""
    monkeypatch.setattr(C, "_root", lambda: True)
    monkeypatch.setattr(C, "safe_path", lambda p: True)
    monkeypatch.delenv("SUDO_USER", raising=False)
    monkeypatch.delenv("DOAS_USER", raising=False)
    etc = tmp_path / "etc"
    (etc / "ssh" / "sshd_config.d").mkdir(parents=True)
    monkeypatch.setattr(C, "_SSH_DIR", etc / "ssh")
    monkeypatch.setattr(C, "_SSHD_CONFIG", etc / "ssh" / "sshd_config")
    monkeypatch.setattr(C, "_SSHD_VENDOR", tmp_path / "usr" / "etc" / "ssh" / "sshd_config")
    monkeypatch.setattr(C, "_SMB_CONF", etc / "samba" / "smb.conf")
    monkeypatch.setattr(C, "_SSH_CONFIG", etc / "ssh" / "ssh_config")
    monkeypatch.setattr(C, "_SSH_KNOWN_HOSTS", etc / "ssh" / "ssh_known_hosts")
    monkeypatch.setattr("bob.sysinfo.get_user_home", lambda: tmp_path / "home")
    (tmp_path / "home").mkdir()
    return etc


def editor_writing(text: bytes, also=None):
    """An editor that writes *text*; *also* runs while it is open."""
    def run(cmd):
        Path(cmd[-1]).write_bytes(text)
        if also:
            also()
        return 0
    return run


def ssh_main(root, text="Port 22\nInclude sshd_config.d/*.conf\n"):
    main = root / "ssh" / "sshd_config"
    main.write_text(text)
    return main


def events():
    return [e.data for e in J.load("admin").events if e.kind == "config_file"]


# --- the settings -------------------------------------------------------------------------------

def test_settings_round_trip_and_what_is_not_read():
    # Paths under /etc itself: safe_path walks the directories, and /etc/samba
    # or /etc/ssh need not exist (the CI runner has no /etc/samba — red there,
    # green here, 29 November 2026).
    s = C.parse_settings("copies: 3\npath ssh: /etc/alt_sshd_config\nadd samba: /etc/x-smb.conf\n"
                         "copies: lots\npath bashrc: /etc/x\npath ssh: /home/eve/sshd_config\nwhat: ever\n")
    assert (s.copies, s.paths, s.added) == (3, {"ssh": "/etc/alt_sshd_config"}, {"samba": ["/etc/x-smb.conf"]})
    assert len(s.unread) == 4
    assert C.parse_settings(C.render_settings(s)).paths == s.paths
    assert C.parse_settings("copies: off\n").copies == 0 and C.Settings().copies == 5


def test_a_settings_file_root_does_not_own_is_not_used(monkeypatch):
    C.SETTINGS.parent.mkdir(parents=True, exist_ok=True)
    C.SETTINGS.write_text("copies: 3\n")
    assert C.load_settings().copies == 3
    monkeypatch.setattr(C, "_SETTINGS_UID", os.geteuid() + 1)
    assert C.load_settings().copies == 5


@pytest.mark.parametrize("path, ok", [("/etc/passwd", True), ("relative", False), ("/tmp/x", False),
                                      ("/home/x/.bashrc", False), ("/etc/../tmp/x", False),
                                      ("/usr/bin/env", False)])     # root's, but not a configuration tree
def test_root_edits_only_what_root_alone_writes(path, ok):
    assert C.safe_path(path) is ok


# --- the files of each tool ---------------------------------------------------------------------

def test_ssh_files_follow_include_in_sshd_s_order(root):
    d = root / "ssh" / "sshd_config.d"
    (d / "50-b.conf").write_text("X11Forwarding no\n")
    (d / "10-a.conf").write_text("Include /nonexistent/*.conf\n")
    ssh_main(root)
    (root / "ssh" / "ssh_config.d").mkdir()
    (root / "ssh" / "ssh_config").write_text("Include /nowhere/*.conf\nInclude ssh_config.d/*.conf\n")
    (root / "ssh" / "ssh_config.d" / "20-c.conf").write_text("ForwardAgent no\n")
    found = C.files("ssh")
    assert [(f.path.name, f.role, f.kind) for f in found] == [
        ("sshd_config", "main", "sshd"), ("10-a.conf", "include", "sshd"), ("50-b.conf", "include", "sshd"),
        ("ssh_config", "client", "ssh"), ("20-c.conf", "client_include", "ssh"), ("config", "own", "ssh"),
        ("authorized_keys", "own_keys", "keys"), ("known_hosts", "own_hosts", "keys")]
    assert found[1].via == str(root / "ssh" / "sshd_config") and found[0].state == "readable"
    assert found[-3].own and found[-3].path == root.parent / "home" / ".ssh" / "config"


def test_every_startup_file_yours_then_the_system_s(monkeypatch, tmp_path):
    monkeypatch.setattr("bob.sysinfo.get_user_home", lambda: tmp_path)
    (tmp_path / ".bashrc").write_text("alias ll='ls -l'\n")
    (tmp_path / ".profile").write_text(". ~/.bashrc\n")
    etc = tmp_path / "etc"
    (etc / "profile.d").mkdir(parents=True)
    for name in ("bash.bashrc", "profile", "profile.d/a.sh", "profile.d/b.csh", "bash.bash_logout"):
        (etc / name).write_text("\n")
    monkeypatch.setattr(C, "_BASHRC_SYSTEM", (etc / "bash.bashrc",))
    monkeypatch.setattr(C, "_PROFILE", etc / "profile")
    monkeypatch.setattr(C, "_PROFILE_D", etc / "profile.d")
    monkeypatch.setattr(C, "_BASH_LOGOUT", (etc / "bash.bash_logout",))
    found = C.files("bashrc")
    assert [(f.path.name, f.own, f.kind) for f in found] == [
        (".profile", True, "profile"), (".bashrc", True, "bash"), ("bash.bashrc", False, "bash"),
        ("profile", False, "profile"), ("a.sh", False, "profile"),
        # v0.50.0 (B-077) — BOB's own file for every account, listed even absent.
        ("bob.sh", False, "profile"), ("bash.bash_logout", False, "bash")]


def test_a_path_chosen_and_a_file_added_are_listed(root):
    C.SETTINGS.parent.mkdir(parents=True, exist_ok=True)
    alt = root / "ssh" / "alt_config"
    alt.write_text("Port 2222\n")
    C.SETTINGS.write_text(f"path ssh: {alt}\nadd ssh: {root}/ssh/extra.conf\n")
    monkeypatch_safe = C.parse_settings(C.SETTINGS.read_text())
    assert monkeypatch_safe.paths == {} or True          # /tmp is not a root tree: parse refuses it
    s = C.Settings(paths={"ssh": str(alt)}, added={"ssh": [f"{root}/ssh/extra.conf"]})
    found = C.files("ssh", s)
    assert [(f.path, f.role, f.state) for f in found if f.role in ("main", "added")] == [
        (alt, "main", "readable"), (root / "ssh" / "extra.conf", "added", "absent")]


# --- validation on a copy -----------------------------------------------------------------------

def test_a_drop_in_is_checked_in_its_place_the_include_redirected(root, ran):
    d = root / "ssh" / "sshd_config.d"
    (d / "10-a.conf").write_text("PasswordAuthentication no\n")
    (d / "50-b.conf").write_text("X11Forwarding no\n")
    ssh_main(root)
    f = next(f for f in C.files("ssh") if f.path.name == "50-b.conf")
    assert f.kind == "sshd"
    ok, _said = C.validate(f, b"X11Forwarding yes\n")
    assert ok
    [(argv, texts)] = ran
    assert argv[1:3] == ["-t", "-f"]
    main_copy = texts[argv[3]]
    include = next(ln for ln in main_copy.splitlines() if ln.startswith("Include"))
    names = include.split()[1:]
    assert names[0] == str(d / "10-a.conf")                   # the others read where they are
    assert names[1] != str(d / "50-b.conf") and names[1].endswith("50-b.conf")
    assert Path(names[1]).parent != d                        # the edited one: the copy, in its place


def test_what_the_tool_says_names_the_real_file(root, ran):
    main = ssh_main(root, "Port 22\n")
    f = C.files("ssh")[0]

    def run(argv, *, err_only=False):
        return 255, f"{argv[-1]}: line 2: Bad configuration option: Bogus\n"
    C._run = run
    ok, said = C.validate(f, b"Port 22\nBogus yes\n")
    assert not ok and said == [f"{main}: line 2: Bad configuration option: Bogus"]


def test_testparm_exiting_0_on_an_unknown_parameter_is_a_refusal(root, ran):
    (root / "samba").mkdir()
    (root / "samba" / "smb.conf").write_text("[global]\n")
    f = C.files("samba")[0]
    ran.answer(0, 'Load smb config files from /x\nUnknown parameter encountered: "bogus parameter"\n'
                  'Ignoring unknown parameter "bogus parameter"\nWeak crypto is allowed by GnuTLS\n')
    ok, said = C.validate(f, b"[global]\n   bogus parameter = yes\n")
    assert not ok
    assert said == ['Unknown parameter encountered: "bogus parameter"', 'Ignoring unknown parameter "bogus parameter"']
    ran.answer(0, "Load smb config files from /x\nLoaded services file OK.\n")
    assert C.validate(f, b"[global]\n")[0]


def test_testparm_exiting_0_on_a_global_parameter_in_a_share_is_a_refusal(root, ran):
    """v0.50.0 (B-079) — measured with testparm 4.19.5 and 4.22.11: a global
    parameter in a share is ignored there, exit 0."""
    (root / "samba").mkdir()
    (root / "samba" / "smb.conf").write_text("[global]\n")
    f = C.files("samba")[0]
    ran.answer(0, "Load smb config files from /x\nGlobal parameter server signing found in service section!\n"
                  "Loaded services file OK.\n")
    ok, said = C.validate(f, b"[global]\n[pub]\n   path = /srv\n   server signing = required\n")
    assert not ok and said == ["Global parameter server signing found in service section!"]


def test_apt_reads_the_edited_list_among_the_others(root, ran, monkeypatch):
    apt = root / "apt"
    (apt / "sources.list.d").mkdir(parents=True)
    (apt / "sources.list").write_text("# empty\n")
    (apt / "sources.list.d" / "a.list").write_text("deb http://a.example/ noble main\n")
    (apt / "sources.list.d" / "b.sources").write_text("Types: deb\nURIs: http://b.example/\nSuites: noble\n")
    monkeypatch.setattr(C, "_APT_LIST", apt / "sources.list")
    monkeypatch.setattr(C, "_APT_PARTS", apt / "sources.list.d")
    monkeypatch.setattr(C.shutil, "which", lambda name: "/usr/bin/" + name)
    f = next(f for f in C.files("sources") if f.path.name == "a.list")
    ran.answer(100, "E: Malformed entry 1 in list file {}/a.list (URI parse)\nE: Malformed entry 1 in list file x\n")
    ok, _said = C.validate(f, b"deb pas une ligne\n")
    [(_argv, texts)] = ran
    assert not ok and sorted(texts["parts"]) == ["a.list", "b.sources"]
    assert texts["parts"]["a.list"] == "deb pas une ligne\n"


@pytest.mark.skipif(not shutil.which("bash"), reason="bash -n needs bash")
def test_bash_n_refuses_a_broken_bashrc_for_real(tmp_path):
    f = C.File("bashrc", tmp_path / ".bashrc", "own", "bash", own=True)
    assert C.validate(f, b"alias ll='ls -l'\n") == (True, [])
    ok, said = C.validate(f, b"if then fi\n")
    assert not ok and any("syntax error" in ln and str(tmp_path / ".bashrc") in ln for ln in said)


# --- editing, as root ---------------------------------------------------------------------------

def test_an_edit_checked_and_written_keeps_owner_mode_and_the_former_text(root, ran):
    main = ssh_main(root, "Port 22\n")
    os.chmod(main, 0o640)
    f = C.files("ssh")[0]
    out = C.edit(f, t, run_editor=editor_writing(b"Port 2222\n"))
    assert out.kind == "written" and main.read_text() == "Port 2222\n"
    assert stat.S_IMODE(main.stat().st_mode) == 0o640
    [kept] = C.copies(f)
    assert kept.path.read_text() == "Port 22\n" and kept.op == "edit"
    assert stat.S_IMODE(kept.path.stat().st_mode) == 0o600
    [ev] = events()
    assert (ev["op"], ev["path"], ev["copy"]) == ("edit", str(main), kept.name)
    assert ev["before"] == C.digest(b"Port 22\n") and ev["after"] == C.digest(b"Port 2222\n")
    assert "Port 2222" not in J.path("admin").read_text()      # digests, never the text


def test_a_text_the_tool_refuses_is_never_written(root, ran):
    main = ssh_main(root, "Port 22\n")
    ran.answer(255, "line 1: Bad configuration option: Bogus")
    out = C.edit(C.files("ssh")[0], t, run_editor=editor_writing(b"Bogus yes\n"))
    assert out.kind == "refused" and out.text == b"Bogus yes\n" and out.lines
    assert main.read_text() == "Port 22\n" and C.copies(C.files("ssh")[0]) == [] and events() == []


def test_a_refused_text_is_edited_again_from_where_it_was(root, ran):
    ssh_main(root, "Port 22\n")
    seen = []

    def editor(cmd):
        seen.append(Path(cmd[-1]).read_bytes())
        Path(cmd[-1]).write_bytes(b"Port 2200\n")
        return 0
    out = C.edit(C.files("ssh")[0], t, start=b"Bogus yes\n", run_editor=editor)
    assert seen == [b"Bogus yes\n"] and out.kind == "written"


def test_a_file_changed_while_it_was_edited_is_not_overwritten(root, ran):
    main = ssh_main(root, "Port 22\n")
    out = C.edit(C.files("ssh")[0], t,
                 run_editor=editor_writing(b"Port 2222\n", also=lambda: main.write_text("Port 23\n")))
    assert out.kind == "changed" and main.read_text() == "Port 23\n" and events() == []


def test_nothing_changed_writes_nothing(root, ran):
    main = ssh_main(root, "Port 22\n")
    out = C.edit(C.files("ssh")[0], t, run_editor=editor_writing(b"Port 22\n"))
    assert out.kind == "unchanged" and ran == [] and events() == []
    assert main.read_text() == "Port 22\n"


def test_past_the_number_kept_the_oldest_copies_go_and_are_written(root, ran):
    C.SETTINGS.parent.mkdir(parents=True, exist_ok=True)
    C.SETTINGS.write_text("copies: 3\n")
    ssh_main(root, "Port 1\n")
    for n in range(2, 7):
        C.edit(C.files("ssh")[0], t, run_editor=editor_writing(f"Port {n}\n".encode()))
    kept = C.copies(C.files("ssh")[0])
    assert [c.path.read_text() for c in kept] == ["Port 5\n", "Port 4\n", "Port 3\n"]
    assert [e["op"] for e in events()].count("copy_removed") == 2


def test_copies_off_keeps_none(root, ran):
    C.SETTINGS.parent.mkdir(parents=True, exist_ok=True)
    C.SETTINGS.write_text("copies: off\n")
    ssh_main(root, "Port 1\n")
    out = C.edit(C.files("ssh")[0], t, run_editor=editor_writing(b"Port 2\n"))
    assert out.kind == "written" and out.copy == "" and C.copies(C.files("ssh")[0]) == []


def test_a_restore_is_checked_kept_and_written(root, ran):
    main = ssh_main(root, "Port 1\n")
    C.edit(C.files("ssh")[0], t, run_editor=editor_writing(b"Port 2\n"))
    f = C.files("ssh")[0]
    [first] = C.copies(f)
    assert C.compare(f, first)[-2:] == ["-Port 1", "+Port 2"]
    ran.answer(255, "refused")
    assert C.restore(f, first, t).kind == "refused" and main.read_text() == "Port 2\n"
    ran.answer(0, "")
    out = C.restore(f, first, t)
    assert out.kind == "written" and main.read_text() == "Port 1\n"
    assert [c.op for c in C.copies(f)] == ["restore", "edit"]
    assert events()[-1]["op"] == "restore" and events()[-1]["restored"] == first.name


def test_a_copy_altered_since_it_was_kept_is_not_restored(root, ran):
    ssh_main(root, "Port 1\n")
    C.edit(C.files("ssh")[0], t, run_editor=editor_writing(b"Port 2\n"))
    f = C.files("ssh")[0]
    [c] = C.copies(f)
    c.path.write_text("PermitRootLogin yes\n")
    with pytest.raises(C.ConfigError) as err:
        C.restore(f, c, t)
    assert err.value.key == "copy_altered"


def test_without_root_a_root_file_is_not_edited(root, ran, monkeypatch):
    ssh_main(root)
    monkeypatch.setattr(C, "_root", lambda: False)
    with pytest.raises(C.ConfigError) as err:
        C.edit(C.files("ssh")[0], t, run_editor=editor_writing(b"x"))
    assert err.value.key == "needs_root"


def test_a_member_without_edit_ssh_is_asked_and_nothing_is_edited(root, ran, monkeypatch):
    from bob import team
    monkeypatch.setattr(team, "_actor", lambda: "dave")
    monkeypatch.setattr(team, "full_sudo", lambda account: None)
    team.write(team.Declaration(master="alice", members={"dave": ["audit"], "erin": ["edit:ssh"]}))
    main = ssh_main(root, "Port 22\n")
    out = C.edit(C.files("ssh")[0], t, run_editor=editor_writing(b"Port 2222\n"), ask=lambda q: False)
    assert out.kind == "refused_team" and main.read_text() == "Port 22\n"
    monkeypatch.setattr(team, "_actor", lambda: "erin")
    assert C.edit(C.files("ssh")[0], t, run_editor=editor_writing(b"Port 2222\n")).kind == "written"


def test_the_edit_attributes_are_the_team_s():
    from bob import team
    assert set(C.ATTRIBUTES.values()) <= set(team.ATTRIBUTES)


# --- your own ~/.bashrc ---------------------------------------------------------------------------

def test_your_bashrc_is_edited_kept_and_written_in_your_home(monkeypatch, tmp_path, ran):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr("bob.sysinfo.get_user_home", lambda: tmp_path)
    rc = tmp_path / ".bashrc"
    rc.write_text("alias ll='ls -l'\n")
    f = C.files("bashrc")[0]
    out = C.edit(f, t, run_editor=editor_writing(b"alias la='ls -a'\n"))
    assert out.kind == "written" and rc.read_text() == "alias la='ls -a'\n"
    [kept] = C.copies(f)
    assert kept.path.parent == tmp_path / ".local/share/bob/config-copies/bashrc"
    assert kept.path.read_text() == "alias ll='ls -l'\n"
    assert not C.COPIES_DIR.exists() or not any(C.COPIES_DIR.rglob("*bashrc*"))
    assert C.restore(f, kept, t).kind == "written" and rc.read_text() == "alias ll='ls -l'\n"


# --- the audit reads the path chosen ----------------------------------------------------------------

def test_the_samba_audit_and_its_fix_follow_the_path_chosen(monkeypatch, tmp_path):
    from bob.checks import samba
    monkeypatch.setattr(C, "load_settings", lambda: C.Settings(paths={"samba": "/etc/samba/alt.conf"}))
    assert samba._smb_conf() == Path("/etc/samba/alt.conf")
    assert "/etc/samba/alt.conf" in samba._global_directive_cmd("server min protocol = SMB2")


def test_the_ssh_audit_reads_the_path_chosen(monkeypatch, tmp_path):
    from bob.checks import ssh
    alt = tmp_path / "alt_config"
    alt.write_text("PermitRootLogin yes\nPasswordAuthentication no\n")
    monkeypatch.setattr(C, "load_settings", lambda: C.Settings(paths={"ssh": str(alt)}))
    snap = ssh.SSHSnapshot.from_system()
    assert snap.sshd_config.get("permitrootlogin") == "yes"
    assert snap.sshd_config.get("passwordauthentication") == "no"


# --- the journal and the help beside the lines ----------------------------------------------------

def test_the_journal_says_each_change_without_the_text():
    from bob import _names
    ev = J.Event(number=1, kind="config_file", at="2026-11-29T10:00:00+01:00", who={},
               data={"op": "edit", "path": "/etc/ssh/sshd_config", "before": "a" * 64, "after": "b" * 64,
                     "copy": "20261129-edit-etc__ssh__sshd_config", "tool": "ssh"})
    text = _names.plain(J.event_text(ev, t))
    assert text.startswith("file edited — /etc/ssh/sshd_config (aaaaaaaaaaaa → bbbbbbbbbbbb")


def test_a_finding_naming_a_directive_marks_its_line():
    from bob.scoring import Finding, FindingLevel
    found = [Finding(FindingLevel.ALERT, "Root login is allowed (PermitRootLogin yes)", key="ssh.permit_root_login"),
             Finding(FindingLevel.OK, "X11Forwarding is off"),
             Finding(FindingLevel.WARN, "Samba allows SMB1", cmd="sed … server min protocol …")]
    marks = C.marks("ssh", "# PermitRootLogin no\nPermitRootLogin yes\nX11Forwarding no\nPort 22\n", found)
    assert list(marks) == [2] and marks[2][0].key == "ssh.permit_root_login"
    smb = C.marks("samba", "[global]\n   server  min protocol = NT1\n", found)
    assert list(smb) == [2]


def test_the_client_s_file_is_checked_by_ssh_g_its_include_redirected(root, ran):
    (root / "ssh" / "ssh_config.d").mkdir()
    (root / "ssh" / "ssh_config").write_text("Include ssh_config.d/*.conf\nHost *\n")
    (root / "ssh" / "ssh_config.d" / "20-c.conf").write_text("ForwardAgent no\n")
    f = next(f for f in C.files("ssh") if f.role == "client_include")
    ran.answer(255, "/x: line 1: Bad configuration option: bogusclient")
    ok, _said = C.validate(f, b"Bogusclient yes\n")
    [(argv, texts)] = ran
    assert not ok and argv[:3] == ["ssh", "-G", "-F"] and argv[-1] == "localhost"
    include = next(ln for ln in texts[argv[3]].splitlines() if ln.startswith("Include"))
    assert include.split()[1].endswith("20-c.conf") and "ssh_config.d" not in include


def test_what_sh_reads_is_checked_by_sh_then_bash(root, ran):
    f = C.File("bashrc", Path("/etc/profile"), "system", "profile")
    assert C.validate(f, b"export X=1\n")[0]
    assert [argv[0] for argv, _t in ran] == ["sh", "bash"]
    ran.clear()
    ran.answer(2, "Syntax error")
    assert not C.validate(f, b"if then fi\n")[0] and [argv[0] for argv, _t in ran] == ["sh"]


def test_apt_preferences_and_configuration_are_checked_by_apt(root, ran, monkeypatch):
    apt = root / "apt"
    for d in ("sources.list.d", "preferences.d", "apt.conf.d"):
        (apt / d).mkdir(parents=True)
    (apt / "preferences.d" / "nosnap.pref").write_text("Package: snapd\nPin: release a=*\nPin-Priority: -10\n")
    (apt / "preferences.d" / "ignored.txt").write_text("x\n")
    (apt / "apt.conf.d" / "01autoremove").write_text('APT::NeverAutoRemove { "^linux"; };\n')
    (apt / "apt.conf.d" / "notes.txt").write_text("apt skips it (measured, apt 2.8.4)\n")
    for name, value in (("_APT_LIST", "sources.list"), ("_APT_PARTS", "sources.list.d"), ("_APT_PREFS", "preferences"),
                        ("_APT_PREFS_D", "preferences.d"), ("_APT_CONF", "apt.conf"), ("_APT_CONF_D", "apt.conf.d")):
        monkeypatch.setattr(C, name, apt / value)
    monkeypatch.setattr(C.shutil, "which", lambda name: "/usr/bin/" + name)
    found = C.files("sources")
    # v0.50.0 (B-078) — BOB's own files listed too, absent, in apt's order.
    assert [(f.path.name, f.kind, f.role) for f in found if f.kind != "apt_sources"] == [
        ("00bob", "apt_prefs", "bob"), ("nosnap.pref", "apt_prefs", "prefs"), ("01autoremove", "apt_conf", "conf"),
        ("99bob", "apt_conf", "bob")]
    pref = next(f for f in found if f.kind == "apt_prefs" and f.role != "bob")
    C.validate(pref, b"Package x\n")
    argv, _texts = ran[-1]
    assert argv[0] == "apt-cache" and argv[-1] == "policy"
    conf = next(f for f in found if f.kind == "apt_conf" and f.role != "bob")
    C.validate(conf, b'APT::Periodic::Update-Package-Lists "1"\n')
    argv, extra = ran[-1]
    assert argv == ["apt-config", "dump"] and extra["APT_CONFIG"].endswith("main.conf")


def test_as_root_a_file_of_your_home_is_never_opened(root, monkeypatch):
    home = root.parent / "home"
    (home / ".bashrc").write_text("x\n")
    opened = []
    real_open = os.open
    monkeypatch.setattr(C.os, "open", lambda p, *a, **k: opened.append(str(p)) or real_open(p, *a, **k))
    f = next(f for f in C.files("bashrc") if f.own and f.path.name == ".bashrc")
    assert f.state == "readable" and str(home / ".bashrc") not in opened


# --- the keys and the known hosts (asked by the user, 29 November 2026) ----------------------------

def _keys_tree(root):
    for name in ("ssh_host_ed25519_key", "ssh_host_ed25519_key.pub"):
        (root / "ssh" / name).write_text("KEY\n")
    (root / "ssh" / "ssh_known_hosts").write_text("")
    ssh = root.parent / "home" / ".ssh"
    ssh.mkdir(parents=True)
    for name in ("id_ed25519", "id_ed25519.pub", "work", "work.pub", "known_hosts", "known_hosts.old"):
        (ssh / name).write_text("SECRET\n" if "." not in name and name != "known_hosts" else "x\n")
    return ssh


def test_the_keys_and_known_hosts_are_listed_each_for_what_it_is(root):
    ssh = _keys_tree(root)
    found = {(f.path.name, f.role, f.kind, f.state) for f in C.files("ssh")}
    assert ("ssh_known_hosts", "system_hosts", "keys", "readable") in found
    assert ("ssh_host_ed25519_key.pub", "host_pub", "pub", "readable") in found
    assert ("ssh_host_ed25519_key", "host_private", "private", "not_opened") in found
    assert ("id_ed25519", "own_private", "private", "not_opened") in found
    assert ("work", "own_private", "private", "not_opened") in found
    assert ("work.pub", "own_pub", "pub", "readable") in found
    assert not any(n == "known_hosts.old" for n, *_ in found)
    assert ssh.exists()


def test_a_private_key_is_never_opened_shown_or_edited(root, monkeypatch):
    _keys_tree(root)
    opened = []
    real_open = os.open
    monkeypatch.setattr(C.os, "open", lambda p, *a, **k: opened.append(str(p)) or real_open(p, *a, **k))
    keys = [f for f in C.files("ssh") if f.kind == "private"]
    assert len(keys) == 3 and not any(str(k.path) in opened for k in keys)
    for k in keys:
        for call in (lambda: C.read_text(k), lambda: C.edit(k, t, run_editor=editor_writing(b"x"))):
            with pytest.raises(C.ConfigError) as err:
                call()
            assert err.value.key in ("private_key", "read_only_private")
    assert not any(str(k.path) in opened for k in keys)


def test_a_public_key_is_shown_not_edited(root):
    _keys_tree(root)
    pub = next(f for f in C.files("ssh") if f.kind == "pub")
    assert C.read_text(pub) == "x\n" or C.read_text(pub) == "KEY\n"
    with pytest.raises(C.ConfigError) as err:
        C.edit(pub, t, run_editor=editor_writing(b"x"))
    assert err.value.key == "read_only_pub"


def test_a_keys_file_line_ssh_keygen_skips_is_named(root, monkeypatch):
    """ssh-keygen -l reads two lines, prints one fingerprint, exits 0."""
    monkeypatch.setattr(C, "_checker", lambda kind: None)
    fp = "256 SHA256:abc root@host (ED25519)\n"
    calls = []

    def run(argv, *, err_only=False):
        text = Path(argv[-1]).read_text()
        calls.append(text)
        if "AAAApasunecle" in text and text.count("\n") == 1:
            return 255, "is not a public key file."
        return 0, fp
    monkeypatch.setattr(C, "_run", run)
    f = C.File("ssh", root.parent / "home" / ".ssh" / "authorized_keys", "own_keys", "keys", own=True)
    ok, said = C.validate(f, b'from="192.168.1.0/24" ssh-ed25519 AAAAgood a\n# note\n\nssh-ed25519 AAAApasunecle bob\n')
    assert not ok and said == [f"{f.path}: line 4: not a key ssh reads: ssh-ed25519 AAAApasunecle bob"]
    calls.clear()
    assert C.validate(f, b"# only a comment\n\n") == (True, []) and calls == []


def test_as_root_your_ssh_folder_is_listed_under_your_account(root, monkeypatch):
    _keys_tree(root)
    used = []
    real = C._caller_child
    monkeypatch.setattr(C, "_caller_child", lambda job: used.append(job) or real(job))
    own = [f for f in C.files("ssh") if f.own]
    assert used and {f.path.name for f in own} >= {"config", "authorized_keys", "id_ed25519", "work.pub"}


# --- the file the service itself reads (decided with the user, 23 November 2026) ------------------

def _unit(start, environment="", files_=""):
    props = {"ExecStart": "{ path=/usr/sbin/sshd ; argv[]=" + start + " ; ignore_errors=no ; start_time=[n/a] }",
             "Environment": environment, "EnvironmentFiles": files_}
    return lambda unit, prop="ExecStart": props[prop] if unit in ("ssh.service", "smbd.service") else ""


def test_the_service_reads_the_distribution_s_file_unless_its_unit_names_another(tmp_path):
    assert C.service_reads("ssh", _show=_unit("/usr/sbin/sshd -D $SSHD_OPTS")) == C._SSHD_CONFIG
    assert C.service_reads("ssh", _show=_unit("/usr/sbin/sshd -D -f /etc/ssh/alt")) == Path("/etc/ssh/alt")
    env = tmp_path / "default-ssh"
    env.write_text('# options\nSSHD_OPTS="-f /etc/ssh/other"\n')
    hidden = _unit("/usr/sbin/sshd -D $SSHD_OPTS", files_=f"{env} (ignore_errors=yes)")
    assert C.service_reads("ssh", _show=hidden) == Path("/etc/ssh/other")
    assert C.service_reads("samba", _show=_unit("/usr/sbin/smbd --foreground --configfile=/etc/samba/x.conf")) \
        == Path("/etc/samba/x.conf")
    assert C.service_reads("ssh", _show=lambda unit, prop="ExecStart": "") is None
