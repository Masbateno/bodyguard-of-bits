"""v0.46.0 (B-066) — the team's group under another name than ``bob``.

Decided with the user (4 December 2026): a ``team-group:`` line in
/etc/bob/team.conf; the reports already shared given to the new group; a
system group refused. Precisions agreed the same day: the reports are given at
the change, when the old group is known for sure, never through a link and
only a regular file with one link (the folder is 2770: a member may leave a
link there); the system-group refusal applies when a name is chosen, so a
``bob`` group already serving a team keeps serving it; the bounds are GID_MIN
and GID_MAX of /etc/login.defs. Groups, accounts and root are seams here:
nothing touches the host's.
"""

from __future__ import annotations

import os
from types import SimpleNamespace

import pytest

from bob import fix_journal as FJ
from bob import i18n, team
from bob import shared_reports as S
from bob import team_journal as TJ
from bob.team import Declaration

#: Kept at import: tests/conftest.py replaces it during each test.
_REAL_GROUP_ID = FJ._group_id


@pytest.fixture(autouse=True)
def _english(monkeypatch, tmp_path):
    before = i18n.current_lang()
    i18n.init("en")
    monkeypatch.setattr("bob._privilege.privilege_prefix", lambda: "sudo")
    monkeypatch.setattr("bob._privilege.busybox_only", frozenset)
    monkeypatch.setattr(team, "_LOGIN_DEFS", tmp_path / "login.defs")       # absent: 1000–60000
    monkeypatch.setattr(team, "_actor", lambda: "alice")
    monkeypatch.setattr(S, "DIR", tmp_path / "no-reports")
    yield
    i18n.init(before)


@pytest.fixture
def host(monkeypatch):
    """The host's groups (name → gid, members) and accounts (name → primary gid)."""
    def build(groups=None, accounts=None):
        import grp
        import pwd
        table = {"adm": SimpleNamespace(gr_name="adm", gr_gid=4, gr_mem=[])}
        for name, (gid, members) in (groups or {}).items():
            table[name] = SimpleNamespace(gr_name=name, gr_gid=gid, gr_mem=list(members))
        people = {n: SimpleNamespace(pw_name=n, pw_gid=g) for n, g in (accounts or {}).items()}
        monkeypatch.setattr(grp, "getgrnam", lambda name: table[name])
        monkeypatch.setattr(pwd, "getpwnam", lambda name: people[name])
        monkeypatch.setattr(pwd, "getpwall", lambda: list(people.values()))
    return build


def _declare(**fields):
    decl = Declaration(master="alice", members={"carl": ["note"]}, **fields)
    team.write(decl)
    return decl


def _group_events():
    return [e.data for e in TJ.load().events if e.kind == "team" and e.data.get("op") == "group"]


# --- the line in the declaration ----------------------------------------------------------------------

def test_the_line_is_written_and_read_back():
    _declare(group="bobteam")
    assert "team-group: bobteam\n" in team.CONF.read_text()
    decl = team.load()
    assert decl.group == "bobteam" and not decl.unread_lines and decl.members == {"carl": ["note"]}


def test_without_the_line_the_group_is_bob():
    _declare()
    assert "team-group" not in team.CONF.read_text()
    assert team.group_name() == "bob" and team.group_name(team.load()) == "bob"


@pytest.mark.parametrize("line", ["team-group: Bob!", "team-group: 1team", "team-group: a, b",
                                  "team-group: -x", "team-group: " + "a" * 33])
def test_a_line_that_names_no_group_is_said_not_read(line):
    decl = team.parse("master: alice\n" + line + "\n")
    assert decl.group == "" and decl.unread_lines == [line] and "team-group" not in decl.members


@pytest.mark.parametrize("attribute", ["note", "audit", "equipe"])
def test_a_member_named_team_group_is_not_read_as_the_group(attribute):
    """External review: before 0.46.0 an account named team-group could be
    declared; with one attribute its line read as the team's group, unsaid."""
    line = f"team-group: {attribute}"
    decl = team.parse("master: alice\n" + line + "\n")
    assert decl.group == "" and decl.unread_lines == [line] and "team-group" not in decl.members
    assert team.group_name(decl) == "bob"


def test_a_second_line_is_said_not_read():
    decl = team.parse("master: alice\nteam-group: one\nteam-group: two\n")
    assert decl.group == "one" and decl.unread_lines == ["team-group: two"]


def test_no_account_can_be_named_team_group(host):
    host()
    _declare()
    with pytest.raises(team.TeamError) as exc:
        team.command(["grant", "team-group", "audit"], i18n.t)
    assert exc.value.key == "reserved"


# --- every use of the group follows the name ----------------------------------------------------------

def test_the_reports_and_journals_follow_the_declared_name(host):
    host({"bob": (900, []), "bobteam": (1500, ["carl"])}, {"bob": 900})
    _declare(group="bobteam")
    assert team.team_group().gr_gid == 1500
    assert S.team_gid() == 1500
    assert _REAL_GROUP_ID() == 1500


def test_what_is_said_names_the_declared_group(host):
    host({"bobteam": (1500, [])}, {})
    decl = _declare(group="bobteam")
    lines = team.group_lines(decl, i18n.t)
    assert "    sudo usermod -aG bobteam alice" in lines and "    sudo usermod -aG bobteam carl" in lines
    assert i18n.t("team.group.missing", group="bobteam", accounts="alice, carl") in lines
    assert not any(" bob " in ln or ln.endswith(" bob") for ln in lines)
    # bobteam exists: measured against it, nothing proposes to create a group.
    assert not any("groupadd" in ln for ln in lines) and team.group_gap(decl)["exists"]


def test_a_declared_group_that_became_an_accounts_own_is_not_the_teams(host):
    host({"bobteam": (1500, [])}, {"bobteam": 1500})
    _declare(group="bobteam")
    assert team.team_group() is None and S.team_gid() is None


# --- the command ----------------------------------------------------------------------------------------

def test_a_master_names_another_group(host):
    host({"bob": (900, []), "bobteam": (1500, [])}, {"bob": 900})
    _declare()
    lines = team.command(["group", "bobteam"], i18n.t)
    assert lines[0] == i18n.t("team.done.group", group="bobteam", old="bob")
    assert team.load().group == "bobteam"
    assert [(e["account"], e["value"]) for e in _group_events()] == [("alice", "bob → bobteam")]
    assert "    sudo usermod -aG bobteam alice" in lines       # the gap, under the new name


def test_back_to_bob_takes_the_line_away(host):
    host({"bob": (1400, []), "bobteam": (1500, [])}, {})
    _declare(group="bobteam")
    team.command(["group", "bob"], i18n.t)
    assert team.load().group == "" and "team-group" not in team.CONF.read_text()


def test_only_a_master_changes_it(host, monkeypatch):
    host({"bobteam": (1500, [])}, {})
    _declare()
    monkeypatch.setattr(team, "_actor", lambda: "carl")
    with pytest.raises(team.TeamError) as exc:
        team.command(["group", "bobteam"], i18n.t)
    assert exc.value.key == "not_master" and team.load().group == ""
    attempts = [e.data for e in TJ.load().events if e.kind == "attempt"]
    assert attempts[-1]["action"] == "team_group" and attempts[-1]["outcome"] == "refused"


@pytest.mark.parametrize("name, groups, accounts, key", [
    ("Bob!", {}, {}, "bad_group"),
    ("bobteam", {}, {}, "group_absent"),
    ("bobteam", {"bobteam": (1500, [])}, {"bobteam": 1500}, "group_personal"),
    ("bobteam", {"bobteam": (1500, [])}, {"robert": 1500}, "group_personal"),
    ("sudo", {"sudo": (27, [])}, {}, "group_system"),
    ("nogroup", {"nogroup": (65534, [])}, {}, "group_system"),
    ("bob", {"bob": (1400, [])}, {}, "group_same"),
    ("note", {"note": (1500, [])}, {}, "group_attribute"),
    ("audit", {"audit": (1501, [])}, {}, "group_attribute"),
])
def test_what_root_refuses(host, name, groups, accounts, key):
    host(groups, accounts)
    _declare()
    with pytest.raises(team.TeamError) as exc:
        team.command(["group", name], i18n.t)
    assert exc.value.key == key
    assert team.load().group == "" and not _group_events()


def test_an_absent_group_comes_with_the_command_that_creates_it(host):
    host()
    _declare()
    with pytest.raises(team.TeamError) as exc:
        team.command(["group", "bobteam"], i18n.t)
    assert exc.value.vars["cmd"] == "sudo groupadd bobteam"


def test_the_bounds_are_read_from_login_defs(host):
    team._LOGIN_DEFS.write_text("GID_MIN 2000\nGID_MAX 3000\n")
    host({"bobteam": (1500, []), "ops": (2500, [])}, {})
    _declare()
    with pytest.raises(team.TeamError) as exc:
        team.command(["group", "bobteam"], i18n.t)
    assert exc.value.key == "group_system" and exc.value.vars["lo"] == 2000
    team.command(["group", "ops"], i18n.t)
    assert team.load().group == "ops"


def test_a_bob_group_already_serving_keeps_serving_whatever_its_gid(host):
    """The refusal is at the choice of a name: a system group named bob that
    a team uses today is not taken from it by the upgrade."""
    host({"bob": (990, ["alice"])}, {})
    _declare()
    assert team.team_group().gr_gid == 990 and S.team_gid() == 990


def test_the_reports_of_the_old_group_are_given_at_the_change(host, monkeypatch):
    host({"bob": (900, []), "bobteam": (1500, [])}, {"bob": 900})
    _declare()
    calls = []
    monkeypatch.setattr(S, "ensure", lambda: calls.append("ensure"))
    monkeypatch.setattr(S, "regroup", lambda old, new: calls.append((old, new)) or (3, ["link"]))
    lines = team.command(["group", "bobteam"], i18n.t)
    assert calls == ["ensure", (900, 1500)]          # the old group an account's own: its reports too
    assert i18n.t("team.group_moved", group="bobteam", old="bob", count=3) in lines
    assert i18n.t("team.group_left", count=1, names="link") in lines


def test_without_an_old_group_nothing_is_given(host, monkeypatch):
    host({"bobteam": (1500, [])}, {})
    _declare()
    calls = []
    monkeypatch.setattr(S, "ensure", lambda: calls.append("ensure"))
    monkeypatch.setattr(S, "regroup", lambda old, new: calls.append((old, new)) or (0, []))
    team.command(["group", "bobteam"], i18n.t)
    assert calls == ["ensure"]


def test_a_failure_to_give_them_is_said_the_name_kept(host, monkeypatch):
    host({"bob": (900, []), "bobteam": (1500, [])}, {})
    _declare()
    monkeypatch.setattr(S, "ensure", lambda: None)

    def refused(old, new):
        raise PermissionError(1, "Operation not permitted")
    monkeypatch.setattr(S, "regroup", refused)
    lines = team.command(["group", "bobteam"], i18n.t)
    assert i18n.t("team.group_not_moved", reason="Operation not permitted") in lines
    assert team.load().group == "bobteam"


# --- regroup: never through a link ------------------------------------------------------------------------

@pytest.fixture
def reports(tmp_path, monkeypatch):
    folder = tmp_path / "reports"
    folder.mkdir()
    monkeypatch.setattr(S, "DIR", folder)
    monkeypatch.setattr(S, "_ROOT_UID", os.geteuid())
    changed = []
    real = os.fchown
    monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: changed.append(
        (os.readlink(f"/proc/self/fd/{fd}").rsplit("/", 1)[-1], uid, gid)))
    return folder, changed, real


def test_a_report_of_the_old_group_is_given_to_the_new(reports):
    folder, changed, _ = reports
    (folder / "bob_20261204.log").write_text("x")
    (folder / "bob_20261204.state").write_text("x")
    assert S.regroup(os.getegid(), 1500) == (2, [])
    assert sorted(changed) == [("bob_20261204.log", -1, 1500), ("bob_20261204.state", -1, 1500)]


def test_a_report_of_another_group_is_left_alone(reports):
    folder, changed, _ = reports
    (folder / "bob_20261204.log").write_text("x")
    assert S.regroup(os.getegid() + 12345, 1500) == (0, []) and changed == []


def test_a_link_is_never_followed(reports, tmp_path):
    folder, changed, _ = reports
    target = tmp_path / "roots-file"
    target.write_text("secret")
    (folder / "planted").symlink_to(target)
    assert S.regroup(os.getegid(), 1500) == (0, ["planted"]) and changed == []


def test_a_hard_link_is_never_changed(reports, tmp_path):
    folder, changed, _ = reports
    target = tmp_path / "other-file"
    target.write_text("x")
    os.link(target, folder / "hard")
    assert S.regroup(os.getegid(), 1500) == (0, ["hard"]) and changed == []


@pytest.mark.parametrize("make", ["dir", "fifo"])
def test_what_is_not_a_regular_file_is_named(reports, make):
    folder, changed, _ = reports
    (folder / "odd").mkdir() if make == "dir" else os.mkfifo(folder / "odd")
    assert S.regroup(os.getegid(), 1500) == (0, ["odd"]) and changed == []


def test_a_name_that_could_drive_the_terminal_is_shown_harmless(reports, tmp_path):
    folder, _changed, _ = reports
    (tmp_path / "t").write_text("x")
    (folder / "a\x1b[2Jb").symlink_to(tmp_path / "t")
    assert S.regroup(os.getegid(), 1500)[1] == ["a?[2Jb"]


def test_only_root_gives_them(reports, monkeypatch):
    folder, changed, _ = reports
    (folder / "bob_1.log").write_text("x")
    # The folder stays root's (_ROOT_UID is its owner); only the caller is not
    # root — else the folder's own check would answer in place of this one.
    me = os.geteuid()
    monkeypatch.setattr(os, "geteuid", lambda: me + 1)
    assert S.regroup(os.getegid(), 1500) == (0, []) and changed == []


def test_a_folder_not_roots_is_left(reports, monkeypatch):
    """Root and a folder another account owns: not BOB's to repair."""
    folder, changed, _ = reports
    (folder / "bob_1.log").write_text("x")
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(S, "_ROOT_UID", 0)
    assert S.regroup(os.getegid(), 1500) == (0, []) and changed == []


# --- --manage-team: c on the team's screen (the fifth choice until 0.49.0, B-072) ------------------------

def test_c_on_the_team_screen_names_the_group_through_the_command(host, monkeypatch):
    import sys
    from tests.test_v0450_masters_screen import ENTER, ESC, _Curses, _Screen, keys
    from bob.tui import team as screen
    monkeypatch.setitem(sys.modules, "curses", _Curses)
    monkeypatch.setattr(screen._keys, "complete_escape", lambda s, c, ch: ch)
    monkeypatch.setattr("bob.manage_logs._init_colors_ml", lambda: False)
    host({"bob": (900, []), "bobteam": (1500, [])}, {"bob": 900})
    _declare()
    scr = _Screen(keys("1", "c", "bobteam", ENTER, ESC, ESC, "q"))
    assert screen.run(scr, None, i18n.t) == 0
    assert "5  " not in scr.frames[0]                                  # four choices on the landing screen
    assert "⚑ " + i18n.t("team_tui.team_group_row", group="bob") in scr.frames[1]
    assert "c " + i18n.t("tui.keys.rename_group") in scr.frames[1]
    assert team.load().group == "bobteam"
    assert "⚑ " + i18n.t("team_tui.team_group_row", group="bobteam") in scr.frames[-2]
    # v0.46.0 — what it did, on a page of its own: the status line cut it at the edge (real Mint).
    result = scr.frames[-3]
    assert i18n.t("team_tui.group_title") in result and "✔ The team's group is now bobteam (was bob)." in result
    assert "    sudo usermod -aG bobteam alice" in result


def test_a_refusal_shows_whole_with_its_command(host, monkeypatch):
    import sys
    from tests.test_v0450_masters_screen import ENTER, ESC, _Curses, _Screen, keys
    from bob.tui import team as screen
    monkeypatch.setitem(sys.modules, "curses", _Curses)
    monkeypatch.setattr(screen._keys, "complete_escape", lambda s, c, ch: ch)
    monkeypatch.setattr("bob.manage_logs._init_colors_ml", lambda: False)
    host({"bob": (900, [])}, {"bob": 900})
    _declare()
    scr = _Screen(keys("1", "c", "nope", ENTER, ESC, ESC, "q"))
    assert screen.run(scr, None, i18n.t) == 0
    result = scr.frames[-3]
    assert "✖ The group nope does not exist" in result and "To create it:" in result and "\n      sudo groupadd nope" in result
    assert result.count("groupadd") == 1
    assert team.load().group == ""


# --- v0.49.0 (B-072, asked by the user, 5 December 2026) — the group's name at the team's creation ---------

def _creation(host, monkeypatch, *items):
    import sys
    from tests.test_v0450_masters_screen import _Curses, _Screen, keys
    from bob.tui import team as screen
    monkeypatch.setitem(sys.modules, "curses", _Curses)
    monkeypatch.setattr(screen._keys, "complete_escape", lambda s, c, ch: ch)
    monkeypatch.setattr("bob.manage_logs._init_colors_ml", lambda: False)
    monkeypatch.setattr(team, "_actor", lambda: "alice")
    # v0.56.0 (B-114) — the creator is a legitimate full-sudo admin; init now
    # fails closed otherwise (tested on its own in test_v0430_team).
    monkeypatch.setattr(team, "full_sudo", lambda *a, **k: True)
    scr = _Screen(keys(*items))
    assert screen.run(scr, None, i18n.t) == 0
    return scr


def test_the_creation_asks_the_group_s_name_and_gives_it(host, monkeypatch):
    from tests.test_v0450_masters_screen import ENTER, ESC
    host({"bob": (900, []), "bobteam": (1500, [])}, {"bob": 900})
    scr = _creation(host, monkeypatch, "1", ENTER, "y", "bobteam", ENTER, ESC, ESC, "q")
    assert any(i18n.t("team_tui.init_group_prompt", group="bob") in f for f in scr.frames)
    decl = team.load()
    assert decl.master == "alice" and decl.group == "bobteam"
    assert "✔ The team's group is now bobteam (was bob)." in scr.frames[-3]


def test_esc_at_the_group_s_name_creates_nothing(host, monkeypatch):
    from tests.test_v0450_masters_screen import ENTER, ESC
    host({"bob": (900, [])}, {"bob": 900})
    scr = _creation(host, monkeypatch, "1", ENTER, "y", ESC, ESC, "q")
    assert team.load() is None
    assert i18n.t("team_wizard.cancelled") in scr.frames[-2]


def test_a_group_s_name_that_does_not_exist_creates_the_team_and_says_how_to_make_it(host, monkeypatch):
    from tests.test_v0450_masters_screen import ENTER, ESC
    host({"bob": (900, [])}, {"bob": 900})
    scr = _creation(host, monkeypatch, "1", ENTER, "y", "nope", ENTER, ESC, ESC, "q")
    decl = team.load()
    assert decl.master == "alice" and decl.group == ""                 # the team stands, under bob
    result = scr.frames[-3]
    assert "✖ The group nope does not exist" in result and "\n      sudo groupadd nope" in result


def test_c_does_not_take_r_from_the_root_relaunch():
    from tests.test_v0450_masters_screen import _Curses
    from bob.tui import _keys
    from bob.tui import team as screen
    assert _keys.conflicts(screen._TEAM_KEYS + (_keys.ROOT,)) == []
    assert _keys.resolve(_Curses, ord("c"), screen._TEAM_KEYS) == _keys.RENAME_GROUP
