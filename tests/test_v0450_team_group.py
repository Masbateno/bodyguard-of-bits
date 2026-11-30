"""v0.45.0 — B-055 step 3: the team's one Linux group, ``bob``.

Decided with the user (28 November 2026): one group, not one per attribute —
it carries the shared reports and journals and the proposed sudoers rule; the
perimeters stay in team.conf. The gap between the declared accounts and the
group's real members is said, with the commands that close it, never run
(26 November: accounts and groups are the administrator's).
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from bob import i18n, team
from bob.team import Declaration


@pytest.fixture(autouse=True)
def _english():
    before = i18n.current_lang()
    i18n.init("en")
    yield
    i18n.init(before)


class _Grp:
    def __init__(self, members=None, gid=900):
        self.group = None if members is None else SimpleNamespace(gr_gid=gid, gr_mem=list(members))

    def getgrnam(self, name):
        if self.group is None or name != "bob":
            raise KeyError(name)
        return self.group


class _Pwd:
    def __init__(self, primary=()):
        self.primary = primary

    def getpwnam(self, name):              # no account is named bob here (v0.45.1, B-061)
        raise KeyError(name)

    def getpwall(self):
        return [SimpleNamespace(pw_name=n, pw_gid=900) for n in self.primary] + \
               [SimpleNamespace(pw_name="other", pw_gid=1)]


DECL = Declaration(master="boss", members={"alice": ["audit"], "carl": ["note"]})


def test_no_group_says_so_and_every_account_is_missing():
    gap = team.group_gap(DECL, _Grp(None), _Pwd())
    assert gap == {"exists": False, "missing": ["alice", "boss", "carl"], "extra": []}


def test_a_primary_group_is_that_accounts_own_declared_or_not():
    """v0.45.1 (B-061): 0.45.0 counted it as membership of the team's group."""
    for owner in ("boss", "eve"):
        gap = team.group_gap(DECL, _Grp(["alice"]), _Pwd(primary=[owner]))
        assert gap["personal"] == [owner] and gap["missing"] == gap["extra"] == []


def test_an_undeclared_supplementary_member_is_extra():
    gap = team.group_gap(DECL, _Grp(["alice", "boss", "carl", "mallory"]), _Pwd())
    assert gap["extra"] == ["mallory"] and gap["missing"] == []


def test_each_gap_comes_with_its_command_never_run(monkeypatch):
    monkeypatch.setattr("bob._privilege.privilege_prefix", lambda: "sudo")
    lines = team.group_lines(DECL, i18n.t, {"exists": False, "missing": ["alice"], "extra": ["mallory"]})
    assert lines[0].startswith("The team's group bob does not exist")
    assert "    sudo groupadd bob" in lines
    assert "    sudo usermod -aG bob alice" in lines
    assert "    sudo gpasswd -d mallory bob" in lines


def test_doas_where_only_doas_is(monkeypatch):
    monkeypatch.setattr("bob._privilege.privilege_prefix", lambda: "doas")
    lines = team.group_lines(DECL, i18n.t, {"exists": True, "missing": ["alice"], "extra": []})
    assert "    doas usermod -aG bob alice" in lines


def test_no_gap_is_said_too():
    lines = team.group_lines(DECL, i18n.t, {"exists": True, "missing": [], "extra": []})
    assert lines == ["The group bob holds the team's accounts, no more"]


def test_bob_team_shows_the_gap(monkeypatch):
    monkeypatch.setattr(team, "load", lambda: DECL)
    monkeypatch.setattr(team, "group_gap", lambda decl: {"exists": False, "missing": ["alice"], "extra": []})
    monkeypatch.setattr(team, "_actor", lambda: "boss")
    text = "\n".join(team.show(i18n.t))
    assert "does not exist" in text and "groupadd bob" in text


def test_french():
    i18n.init("fr")
    lines = team.group_lines(DECL, i18n.t, {"exists": True, "missing": ["alice"], "extra": []})
    assert lines[0] == "Déclarés mais hors du groupe bob : alice. Pour les ajouter :"


# --- the journals' group --------------------------------------------------------------------

from bob import fix_journal as FJ  # noqa: E402

#: Kept at import: tests/conftest.py replaces it during each test, so that no
#: journal ever touches the host's groups.
_REAL_GROUP_ID = FJ._group_id


class _Groups:
    def getgrnam(self, name):
        gids = {"bob": 900, "adm": 4}
        if name not in gids:
            raise KeyError(name)
        return SimpleNamespace(gr_gid=gids[name])


@pytest.fixture
def groups(monkeypatch):
    import grp
    import pwd
    monkeypatch.setattr(grp, "getgrnam", _Groups().getgrnam)
    monkeypatch.setattr(pwd, "getpwnam", _Pwd().getpwnam)


def test_with_a_team_the_journals_are_the_groups(groups, monkeypatch):
    monkeypatch.setattr(team, "load", lambda: DECL)
    assert _REAL_GROUP_ID() == 900


def test_without_a_team_they_stay_adms(groups, monkeypatch):
    monkeypatch.setattr(team, "load", lambda: None)
    assert _REAL_GROUP_ID() == 4


def test_a_team_without_its_group_keeps_adm(monkeypatch):
    import grp
    monkeypatch.setattr(grp, "getgrnam", lambda name: SimpleNamespace(gr_gid=4) if name == "adm" else
                        (_ for _ in ()).throw(KeyError(name)))
    monkeypatch.setattr(team, "load", lambda: DECL)
    assert _REAL_GROUP_ID() == 4


def test_a_journal_made_before_the_team_is_brought_to_its_group(groups, monkeypatch):
    calls = []
    monkeypatch.setattr(team, "load", lambda: DECL)
    monkeypatch.setattr(FJ, "_group_id", _REAL_GROUP_ID)
    monkeypatch.setattr(FJ.os, "fchown", lambda fd, uid, gid: calls.append((fd, uid, gid)))
    FJ._regroup(7, SimpleNamespace(st_uid=FJ._JOURNAL_UID, st_gid=4))
    FJ._regroup(8, SimpleNamespace(st_uid=FJ._JOURNAL_UID, st_gid=900))     # already: nothing
    FJ._regroup(9, SimpleNamespace(st_uid=FJ._JOURNAL_UID + 1, st_gid=4))   # not root's: untouched
    assert calls == [(7, FJ._JOURNAL_UID, 900)]


def test_an_existing_journal_and_its_folder_follow_the_team_when_opened(monkeypatch):
    """Through the real opening (tests/conftest.py puts the journals in a
    folder of the test's own): the folder and the file brought to the group."""
    import os
    fd, dfd = FJ._open_locked()
    os.write(fd, b"x")                               # not empty: an existing journal
    os.close(fd)
    os.close(dfd)
    calls = []
    real_fchown = FJ.os.fchown
    monkeypatch.setattr(FJ, "_group_id", lambda: 54321)
    monkeypatch.setattr(FJ.os, "fchown", lambda f, uid, gid: calls.append(gid))
    fd, dfd = FJ._open_locked()
    os.close(fd)
    os.close(dfd)
    monkeypatch.setattr(FJ.os, "fchown", real_fchown)
    assert calls.count(54321) == 2                   # the folder, then the file
