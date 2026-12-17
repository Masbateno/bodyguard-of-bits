"""v0.45.1 (B-061) — an account's personal group is never the team's.

0.45.0 took any group named ``bob`` for the team's. Where accounts get a group
of their own, an account named ``bob`` has one of that name: measured on
Debian 13 and Alpine 3.24 (containers, root, the real code), that account, not
declared, read a report of the team and wrote in its folder, the journals were
its group's, and BOB proposed adding the members to it. Groups, accounts and
root are seams here: nothing touches the host's.
"""

from __future__ import annotations

import os
import stat
from types import SimpleNamespace

import pytest

from bob import fix_journal as FJ, i18n, shared_reports as S, team
from bob.team import Declaration

#: Kept at import: tests/conftest.py replaces it during each test.
_REAL_GROUP_ID = FJ._group_id

DECL = Declaration(master="alice", members={"carl": ["note"]})


@pytest.fixture(autouse=True)
def _english(monkeypatch):
    before = i18n.current_lang()
    i18n.init("en")
    monkeypatch.setattr("bob._privilege.privilege_prefix", lambda: "sudo")
    monkeypatch.setattr("bob._privilege.busybox_only", frozenset)
    yield
    i18n.init(before)


@pytest.fixture
def host(monkeypatch):
    """The host's groups and accounts: the group bob (None: absent) and each
    account's primary group."""
    def build(members=(), accounts=None, gid=900):
        import grp
        import pwd
        accounts = accounts or {}
        groups = {"adm": SimpleNamespace(gr_gid=4, gr_mem=[])}
        if members is not None:
            groups["bob"] = SimpleNamespace(gr_gid=gid, gr_mem=list(members))
        people = {n: SimpleNamespace(pw_name=n, pw_gid=g) for n, g in accounts.items()}
        monkeypatch.setattr(grp, "getgrnam", lambda name: groups[name])
        monkeypatch.setattr(pwd, "getpwnam", lambda name: people[name])
        monkeypatch.setattr(pwd, "getpwall", lambda: list(people.values()))
        monkeypatch.setattr(team, "load", lambda: DECL)
    return build


# --- whose group it is ----------------------------------------------------------------------

@pytest.mark.parametrize("members, accounts, is_teams", [
    ((), {"bob": 900}, False),                  # the account bob and its own group
    (("alice",), {"bob": 900}, False),          # ... even with a member in it
    ((), {}, True),                             # no account bob
    ((), {"bob": 100}, True),                   # an account bob, whose group is another
    ((), {"robert": 900}, False),               # bob renamed (usermod -l keeps the group; measured on Debian 13)
    ((), {"alice": 900}, False),                # a declared account's primary group is still its own
    (("alice", "eve"), {"alice": 100}, True),   # supplementary members only
    (None, {"bob": 900}, False),                # no group at all
])
def test_the_teams_group_is_never_the_account_bobs_own(host, members, accounts, is_teams):
    host(members, accounts)
    assert (team.team_group() is not None) is is_teams
    assert (S.team_gid() == 900) is is_teams
    assert _REAL_GROUP_ID() == (900 if is_teams else 4)


# --- what is said ---------------------------------------------------------------------------

@pytest.mark.parametrize("owner", ["bob", "robert", "carl"])
def test_nothing_is_proposed_that_adds_a_member_to_it(host, owner):
    host((), {owner: 900, "alice": 1000})
    lines = team.group_lines(DECL, i18n.t)
    assert len(lines) == 1 and lines[0].startswith(f"The group bob is the primary group of {owner}: an account's own")
    assert not any("usermod" in ln or "groupadd" in ln for ln in lines)


def test_the_members_0_45_0_proposed_adding_come_with_the_way_back(host):
    host(("alice", "bob", "stranger"), {"bob": 900})
    lines = team.group_lines(Declaration(master="alice", members={"bob": ["audit"]}), i18n.t)
    assert "    sudo gpasswd -d alice bob" in lines
    assert len([ln for ln in lines if "gpasswd" in ln]) == 1     # not bob itself, nor an undeclared account


def test_the_account_is_asked_by_name_where_accounts_are_not_listed(host, monkeypatch):
    """A directory service may answer for an account without listing it."""
    import pwd
    host((), {"bob": 900})
    monkeypatch.setattr(pwd, "getpwall", lambda: [])
    assert team.find_group()[1] == ["bob"] and team.team_group() is None


def test_french(host):
    host(("alice",), {"bob": 900})
    i18n.init("fr")
    lines = team.group_lines(DECL, i18n.t)
    assert lines[0].startswith("Le groupe bob est le groupe principal de bob : le groupe d'un compte")
    assert lines[1].startswith("Autres comptes déclarés présents dans le groupe bob, qui n'est pas celui de l'équipe : alice.")


def _team_screen(monkeypatch, decl, width, *typed):
    """--manage-team's member list, driven on a screen *width* wide."""
    import sys
    from bob.tui import team as screen
    from tests import test_v0430_team_screen as T
    monkeypatch.setitem(sys.modules, "curses", T._Curses)
    monkeypatch.setattr(team, "load", lambda: decl)
    monkeypatch.setattr(team, "_actor", lambda: "alice")
    scr = T._Screen(T.keys(T.ENTER, *typed, T.ESC, "q"))
    monkeypatch.setattr(scr, "getmaxyx", lambda: (24, width))
    assert screen.run(scr, None, i18n.t) == 0
    return scr


@pytest.mark.parametrize("lang", ["en", "fr"])
@pytest.mark.parametrize("width", [80, 110])
@pytest.mark.parametrize("count", [0, 40])
def test_the_screen_shows_the_whole_warning_whatever_its_size(host, monkeypatch, lang, width, count):
    """Seen on the real Mint's screen (30 November 2026): cut at the edge, it
    lost what not to do. First on the screen: no list pushes it off."""
    host(("alice",), {"bob": 900})
    i18n.init(lang)
    decl = Declaration(master="alice", members={f"m{n:02}": ["audit"] for n in range(count)})
    frame = " ".join(_team_screen(monkeypatch, decl, width).frames[1].split())
    for key in ("personal", "personal_added"):
        assert i18n.t("team.group." + key, group="bob", accounts="alice", owners="bob") in frame
    assert "sudo gpasswd -d alice bob" in frame


def test_the_list_still_acts_on_the_member_shown_under_the_warning(host, monkeypatch):
    host(("alice",), {"bob": 900})
    from bob.tui import team as screen
    opened = []
    monkeypatch.setattr(screen, "_member", lambda *a: opened.append(a[-1]) or "")
    from tests import test_v0430_team_screen as T
    scr = _team_screen(monkeypatch, Declaration(master="alice", members={"carl": ["note"], "dave": ["note"]}), 110, "j", T.ENTER)
    assert opened == ["dave"]
    # the line drawn highlighted is that member's, never one of the warning's
    lit = [text for text, attr in scr.drawn if attr == T._Curses.A_REVERSE and text.strip()]
    assert any("carl" in text for text in lit) and any("dave" in text for text in lit)
    assert not any("primary group" in text or "gpasswd" in text for text in lit)


@pytest.mark.parametrize("personal", [False, True])
def test_the_selected_member_is_always_on_the_screen(host, monkeypatch, personal):
    """Simulated on 0.45.0 (40 members, 24 lines): G selected the last member
    unseen. From the first member, the top is back."""
    host(("alice",), {"bob": 900} if personal else {})
    decl = Declaration(master="alice", members={f"m{n:02}": ["audit"] for n in range(40)})
    frames = _team_screen(monkeypatch, decl, 110, "G", "g").frames
    first, last = " 1  m00", "40  m39"            # the rows: the names are also in the text under them
    assert first in frames[1] and last not in frames[1]
    assert last in frames[2] and first not in frames[2]
    assert first in frames[3] and "master — every attribute" in frames[3]


def test_what_is_under_a_long_list_is_reached_from_its_last_member(host, monkeypatch):
    host(("alice",), {})
    decl = Declaration(master="alice", members={f"m{n:02}": ["audit"] for n in range(5)} | {f"z{n:02}": [] for n in range(30)})
    monkeypatch.setattr(team, "group_gap", lambda d: {"exists": True, "missing": ["m00"], "extra": []})
    frames = _team_screen(monkeypatch, decl, 110, "G").frames
    assert "usermod -aG bob m00" not in frames[1]
    assert "usermod -aG bob m00" in frames[2] and "z29" in frames[2]


# --- what 0.45.0 opened is closed -----------------------------------------------------------

@pytest.fixture
def folders(tmp_path, monkeypatch):
    reports, journals = tmp_path / "reports", tmp_path / "log"
    for d, mode in ((reports, 0o2770), (journals, 0o750)):
        d.mkdir()
        d.chmod(mode)
    (reports / "kept.txt").write_text("kept")
    given = {}
    monkeypatch.setattr(S, "DIR", reports)
    monkeypatch.setattr(FJ, "DIR", journals)
    monkeypatch.setattr(FJ, "_group_id", lambda: 4)
    monkeypatch.setattr(S, "_ROOT_UID", os.getuid())
    monkeypatch.setattr(S.os, "geteuid", lambda: 0)
    monkeypatch.setattr(S.os, "fchown", lambda fd, uid, gid: given.update(
        {os.readlink(f"/proc/self/fd/{fd}"): gid}))
    return reports, journals, given


def test_both_folders_are_taken_back_and_their_content_kept(host, folders):
    reports, journals, given = folders
    host((), {"bob": os.getgid()}, gid=os.getgid())
    assert S.close_personal() == [reports, journals]
    assert given == {str(reports): 0, str(journals): 4}
    assert stat.S_IMODE(reports.stat().st_mode) & 0o777 == 0o700
    assert stat.S_IMODE(journals.stat().st_mode) == 0o750
    assert (reports / "kept.txt").read_text() == "kept"


@pytest.mark.parametrize("case", ["the team's group", "another group's folder", "not root's folder", "not root"])
def test_any_other_folder_is_left_as_it_is(host, folders, monkeypatch, case):
    reports, journals, given = folders
    gid = os.getgid() + (1 if case == "another group's folder" else 0)
    host((), {} if case == "the team's group" else {"bob": gid}, gid=gid)
    if case == "not root's folder":
        monkeypatch.setattr(S, "_ROOT_UID", os.getuid() + 1)
    if case == "not root":
        monkeypatch.setattr(S.os, "geteuid", lambda: 1000)
    assert S.close_personal() == [] and given == {}
    assert stat.S_IMODE(reports.stat().st_mode) & 0o777 == 0o770


def test_folders_that_do_not_exist_are_not_made(host, tmp_path, monkeypatch, folders):
    host((), {"bob": os.getgid()}, gid=os.getgid())
    monkeypatch.setattr(S, "DIR", tmp_path / "none")
    monkeypatch.setattr(FJ, "DIR", tmp_path / "none-either")
    assert S.close_personal() == [] and not (tmp_path / "none").exists()


def test_an_audit_as_root_closes_them_and_says_so(monkeypatch, tmp_path, capsys):
    from pathlib import Path
    from bob import __main__ as M, _collector as C
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr("bob.__main__.os.geteuid", lambda: 0)
    monkeypatch.setattr("bob._sandbox._invoker_identity", lambda: (1003, 1003, [1003]))
    monkeypatch.setattr(C, "split", lambda identity, served=None: 5)
    order = []
    monkeypatch.setattr(S, "close_personal", lambda: order.append("close") or [Path("/var/lib/bob/reports")])
    monkeypatch.setattr(S, "ensure", lambda: order.append("ensure"))
    assert M.main(["--offline", "--lang=en"]) == 5
    assert order == ["close", "ensure"]
    assert "/var/lib/bob/reports belonged to the group bob, which is an account's own" in capsys.readouterr().err
