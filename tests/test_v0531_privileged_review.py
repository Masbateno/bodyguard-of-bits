"""v0.53.1 — three defects found reviewing BOB's privileged execution (17 December 2026).

B-099: ``team.full_sudo`` counted ``(postgres) ALL`` — anything, as postgres —
as a full sudo, so an account limited to BOB that also had it was asked, not
refused, outside its perimeter; doas: a later ``deny`` was not read (doas
applies the last rule that matches).

B-100: the account a team event names, and the account whose sudo rules root
reads, came from the child; root now measures it itself (the login uid).

B-101: polkit's proposed command did not quote the path, and proposed a chmod
for a rule that, followed, is no file (a link to /dev/null).
"""

from __future__ import annotations

import os
import shlex
import stat
from types import SimpleNamespace

import pytest

from bob import _collector as C
from bob import team
import bob.checks.polkit as pk
from bob.checks.polkit import PolkitSnapshot, check_polkit
from bob.fixes import plan
from tests.helpers import _get_finding


# --- B-099: sudo ---------------------------------------------------------------------------

HEAD = "Matching Defaults entries for x on h:\n    env_reset\n\nUser x may run the following commands on h:\n"

_UIDS = {"postgres": 26, "toor": 0, "alice": 1000}


def _user(name):
    if name not in _UIDS:
        raise KeyError(name)
    return SimpleNamespace(pw_uid=_UIDS[name])


@pytest.fixture
def as_root(monkeypatch):
    monkeypatch.setattr(team.os, "geteuid", lambda: 0)
    monkeypatch.setattr("bob._privilege.privilege_prefix", lambda: "sudo")


def _full(rules: str):
    out = HEAD + "".join(f"    {r}\n" for r in rules.split("\n"))
    return team.full_sudo("x", _run=lambda a: SimpleNamespace(stdout=out, returncode=0), _user=_user)


@pytest.mark.parametrize("rules, full", [
    ("(postgres) ALL", False),
    ("(postgres) NOPASSWD: ALL", False),
    ("(postgres : ALL) ALL", False),
    ("(: wheel) ALL", False),                  # a group only: runs as the invoking account
    ("(#26) ALL", False),
    ("(ALL, !root) ALL", False),
    ("(alice, postgres) ALL", False),
    ("(root) /usr/local/bin/bob\n(postgres) ALL", False),     # the case B-099 names
    ("(ALL : ALL) ALL", True),
    ("(root) ALL", True),
    ("(#0) ALL", True),
    ("(toor) ALL", True),                      # another name for uid 0
    ("(postgres, root) ALL", True),
    ("(postgres) ALL\n(root) ALL", True),
    ("(ADMINS) ALL", None),                    # an alias BOB does not resolve: not refused on a guess
    ("(%admins) ALL", None),
    ("(root) /usr/local/bin/bob\n(ADMINS) ALL", None),
])
def test_only_all_as_root_is_full(as_root, rules, full):
    assert _full(rules) is full


def test_a_name_is_resolved_only_when_it_matters(as_root):
    """A rule without ALL is not looked at, whatever its runas."""
    assert team.full_sudo("x", _run=lambda a: SimpleNamespace(stdout=HEAD + "    (ADMINS) /bin/ls\n", returncode=0),
                          _user=lambda n: pytest.fail("looked up")) is False


# --- B-099: doas ---------------------------------------------------------------------------

@pytest.mark.parametrize("conf, full", [
    ("permit alice\ndeny alice\n", False),
    ("permit :wheel\ndeny alice as root\n", False),
    ("permit alice\ndeny :wheel\n", False),
    ("deny alice\npermit alice\n", True),
    ("permit alice\ndeny alice cmd /bin/sh\n", True),     # one command taken out, like sudo's "!"
    ("permit alice\ndeny alice as postgres\n", True),
    ("permit setenv { A=1 B } alice\n", True),
    ("permit setenv {A=1} alice as root\n", True),
    ("permit nopass setenv { -HOME } alice\ndeny alice\n", False),
])
def test_doas_applies_the_last_rule_that_matches(monkeypatch, conf, full):
    import grp
    monkeypatch.setattr(team.os, "geteuid", lambda: 0)
    monkeypatch.setattr("bob._privilege.privilege_prefix", lambda: "doas")
    monkeypatch.setattr(grp, "getgrall", lambda: [SimpleNamespace(gr_name="wheel", gr_mem=["alice"])])
    assert team.full_sudo("alice", _read=lambda: conf) is full


# --- B-100: the account is root's to measure ---------------------------------------------

def test_a_team_events_account_is_the_one_root_measures(monkeypatch):
    from bob import team_journal as TJ
    written = []
    monkeypatch.setattr(TJ, "append", lambda kind, **data: written.append((kind, data)) or {})
    monkeypatch.setattr(team, "_actor", lambda: "alice")
    reply = C.answer("team_journal.append", {"kind": "attempt", "action": "audit", "attribute": "audit",
                                             "outcome": "confirmed", "account": "mallory", "master": "boss"})
    assert reply[0] == "ok"
    assert written == [("attempt", {"action": "audit", "attribute": "audit", "outcome": "confirmed",
                                    "account": "alice", "master": "boss"})]


def test_root_measuring_no_account_writes_none_of_the_childs(monkeypatch):
    from bob import team_journal as TJ
    written = []
    monkeypatch.setattr(TJ, "append", lambda kind, **data: written.append(data) or {})
    monkeypatch.setattr(team, "_actor", lambda: None)
    C.answer("team_journal.append", {"kind": "attempt", "action": "audit", "outcome": "refused",
                                     "account": "mallory"})
    assert written[0]["account"] == "?"


def test_an_event_without_an_account_gets_none(monkeypatch):
    from bob import team_journal as TJ
    written = []
    monkeypatch.setattr(TJ, "append", lambda kind, **data: written.append(data) or {})
    monkeypatch.setattr(team, "_actor", lambda: "alice")
    C.answer("team_journal.append", {"kind": "attempt", "action": "audit", "outcome": "unattributed"})
    assert "account" not in written[0]


@pytest.mark.parametrize("actor, read", [("alice", ["alice"]), (None, [])])
def test_the_sudo_rules_root_reads_are_the_measured_accounts(monkeypatch, actor, read):
    asked = []
    monkeypatch.setattr(team, "full_sudo", lambda account: asked.append(account) or True)
    monkeypatch.setattr(team, "_actor", lambda: actor)
    reply = C.answer("team.full_sudo", {"account": "root"})
    assert asked == read
    assert reply == ("ok", True if actor else None)


# --- B-101: polkit -------------------------------------------------------------------------

def test_a_rule_path_with_a_blank_stays_one_argument():
    path = "/etc/polkit-1/rules.d/z -R ..rules"
    f = _get_finding(check_polkit(PolkitSnapshot(present=True, writable_rules=[path])), "polkit.rule_writable")
    steps, why = plan(f.cmd)
    assert why == ""
    assert steps == [["sudo", "chown", "root:root", path], ["sudo", "chmod", "g-w,o-w", path]]


def test_a_rule_that_is_no_file_gets_no_command():
    path = "/etc/polkit-1/rules.d/null.rules"
    snap = PolkitSnapshot(present=True, writable_rules=[path], not_regular=[path])
    f = _get_finding(check_polkit(snap), "polkit.rule_writable")
    assert f is not None and not f.cmd


@pytest.mark.parametrize("kind, regular", [(stat.S_IFCHR, False), (stat.S_IFIFO, False), (stat.S_IFREG, True)])
def test_a_rule_followed_to_no_file_is_marked(monkeypatch, kind, regular):
    d = "/etc/polkit-1/rules.d"
    fp = f"{d}/null.rules"
    stats = {d: os.stat_result((stat.S_IFDIR | 0o755, 0, 0, 1, 0, 0, 0, 0, 0, 0)),
             fp: os.stat_result((kind | 0o666, 0, 0, 1, 0, 0, 0, 0, 0, 0))}

    def fake_stat(path, *a, **k):
        if str(path) in stats:
            return stats[str(path)]
        raise OSError("absent")

    monkeypatch.setattr(os, "stat", fake_stat)
    monkeypatch.setattr(os, "listdir", lambda p: ["null.rules"] if str(p) == d else [])
    monkeypatch.setattr(pk, "read_text_capped", lambda *a, **k: "")
    snap = PolkitSnapshot.from_system()
    assert fp in snap.writable_rules
    assert (fp not in snap.not_regular) is regular


def test_the_command_is_shell_quoted_text():
    path = "/etc/polkit-1/rules.d/a b.rules"
    f = _get_finding(check_polkit(PolkitSnapshot(present=True, writable_rules=[path])), "polkit.rule_writable")
    assert shlex.quote(path) in f.cmd


class _Recorder:
    def __init__(self):
        self.calls = []

    def call(self, op, kwargs):
        self.calls.append((op, kwargs))
        return True


def test_the_childs_side_still_sends_the_arguments_by_name():
    """A root-side adapt is root's alone: the child's proxy sends the call's
    own names (the services' argument shuffle is theirs only)."""
    rec = _Recorder()
    C._proxy(rec, "team.full_sudo", C.registry()["team.full_sudo"])("alice")
    C._proxy(rec, "team_journal.append", C.registry()["team_journal.append"])("attempt", outcome="refused",
                                                                               account="alice")
    assert rec.calls == [("team.full_sudo", {"account": "alice"}),
                         ("team_journal.append", {"kind": "attempt", "outcome": "refused", "account": "alice"})]


def test_a_pkla_followed_to_no_file_is_marked_too(monkeypatch):
    root = pk._PKLA_ROOTS[0]
    fp = f"{root}/50-local.d/null.pkla"
    stats = {root: os.stat_result((stat.S_IFDIR | 0o755, 0, 0, 1, 0, 0, 0, 0, 0, 0)),
             fp: os.stat_result((stat.S_IFCHR | 0o666, 0, 0, 1, 0, 0, 0, 0, 0, 0))}

    def fake_stat(path, *a, **k):
        if str(path) in stats:
            return stats[str(path)]
        raise OSError("absent")

    monkeypatch.setattr(os, "stat", fake_stat)
    monkeypatch.setattr(os, "listdir", lambda p: [])
    monkeypatch.setattr(pk, "_iter_pkla", lambda r: [fp] if r == root else [])
    monkeypatch.setattr(pk, "read_text_capped", lambda *a, **k: "")
    snap = PolkitSnapshot.from_system()
    assert fp in snap.writable_rules and fp in snap.not_regular
