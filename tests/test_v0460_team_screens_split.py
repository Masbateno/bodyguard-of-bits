"""v0.46.0 (B-055 step 4, bloc A) — the team's screens split as the audit does.

Designed with the user (3 December 2026): ``sudo bob --team``, ``--manage-team``,
``--journals`` and ``--team-journal`` split; the child, the account behind sudo
or doas, runs the screen, and root serves a closed list of the team's
operations — each an intention (the words of ``--team``, a notepad's name and
rights), checked; the declaration, the author and the perimeter are root's to
read. Operations are run here through the real ``answer`` (JSON up, pickle
down); the files are the test's own (tests/conftest.py).
"""

from __future__ import annotations

import json
import os
import pickle

import pytest

from bob import _collector as C, i18n, journals as J, notepads as N, team, team_journal as TJ

ME = __import__("pwd").getpwuid(os.getuid()).pw_name


class _Wire(C._Client):
    def __init__(self) -> None:
        self.sent: "list[dict]" = []

    def _exchange(self, op, kwargs):
        up = json.loads(json.dumps({"op": op, "kwargs": kwargs}))
        self.sent.append(up["kwargs"])
        return pickle.loads(pickle.dumps(C.answer(up["op"], up["kwargs"])))


@pytest.fixture(autouse=True)
def _english():
    before = i18n.current_lang()
    i18n.init("en")
    yield
    i18n.init(before)


def declare(master="alice", **members):
    decl = team.Declaration(master=master, members={k: list(v) for k, v in members.items()})
    TJ.append("team", op="init", account=master, attributes=[], digest=team.write(decl))


def events(kind):
    return [e.data for e in TJ.load().events if e.kind == kind]


# --- the closed list ------------------------------------------------------------------------

def test_every_screen_operation_resolves_and_each_site_exists():
    import importlib
    for name, op in C._SCREENS.items():
        assert callable(C._resolve(op.module, op.target)), name
        for module, attr in op.sites:
            assert hasattr(importlib.import_module(module), attr), (name, module, attr)


def _sent(op, **kwargs):
    extra = {"answers": [], "lang": "en", "terminal": False} if C._SCREENS[op].dialog else {}
    return C.answer(op, {**kwargs, **extra})


@pytest.mark.parametrize("op, kwargs", [
    ("team.command", {"args": []}),
    ("team.command", {"args": ["grant"] * 9}),
    ("team.command", {"args": ["grant", "x" * 255]}),
    ("team.command", {"args": ["grant", 3]}),
    ("team.command", {"args": "grant dave audit"}),
    ("journals.load", {"name": "fixes"}),
    ("journals.load", {"name": "../../etc/shadow"}),
    ("journals.journal_lines", {"name": "team.journal"}),
    ("notepads.set_rights_asked", {"name": "dave", "changes": {"eve": 7}}),
    ("notepads.set_rights_asked", {"name": "dave", "changes": {"eve": True}}),
    ("notepads.set_rights_asked", {"name": "dave", "changes": {}}),
    ("notepads.set_rights_asked", {"name": "dave", "changes": [["eve", 4]]}),
    ("notepads.set_rights_asked", {"name": "dave", "changes": {f"a{i}": 4 for i in range(65)}}),
    ("notepads.repair_asked", {"name": "x" * 65}),
    ("fix_journal.archive_names", {"name": "x", "directory": "/root"}),
    ("journals.set_categories", {"cats": ["config"] * 17, "on": True}),
    ("journals.set_categories", {"cats": ["config"], "on": "yes"}),
])
def test_a_value_an_operation_does_not_take_is_refused(op, kwargs):
    reply = _sent(op, **kwargs)
    assert reply[:2] == ("err", "Refused"), reply


# --- an operation asks before it writes: replayed, it writes once ----------------------------

def test_a_change_outside_the_perimeter_is_asked_here_and_written_once(monkeypatch):
    declare(master="alice", dave=["audit"])
    monkeypatch.setattr(team, "_actor", lambda: "dave")
    writes = []
    real_write = team.write
    monkeypatch.setattr(team, "write", lambda decl: writes.append(1) or real_write(decl))
    asked, wire = [], _Wire()
    said = []
    wire.dialog("team.command", {"args": ["grant", ME, "audit"]}, lambda q: asked.append(q) or True, said.append)
    assert len(asked) == 1 and asked[0].endswith(" " + i18n.t("team.confirm"))
    assert writes == [1]                                               # once, though root ran twice
    assert [e["outcome"] for e in events("attempt")] == ["confirmed"]  # one attempt, not two
    assert ME in team.load().members


def test_a_no_is_written_once_and_nothing_changes(monkeypatch):
    declare(master="alice", dave=["audit"])
    monkeypatch.setattr(team, "_actor", lambda: "dave")
    _Wire().dialog("team.command", {"args": ["grant", ME, "audit"]}, lambda q: False, lambda s: None)
    assert ME not in team.load().members
    assert [e["outcome"] for e in events("attempt")] == ["abandoned"]


def test_without_a_terminal_root_does_as_0_45_1_did(monkeypatch):
    """No one to ask: carried out, written not confirmed — root's own path."""
    declare(master="alice", dave=["audit"])
    monkeypatch.setattr(team, "_actor", lambda: "dave")
    monkeypatch.setattr(C, "_interactive", lambda: False)
    monkeypatch.setattr(team, "_interactive", lambda: False)
    _Wire().dialog("team.command", {"args": ["grant", ME, "audit"]}, None, lambda s: None)
    assert [e["outcome"] for e in events("attempt")] == ["unconfirmed"]


def test_the_journals_ceiling_asks_both_questions_here_then_writes_once(monkeypatch):
    declare(master="alice")
    monkeypatch.setattr(team, "_actor", lambda: "alice")
    writes = []
    real = J.write_settings
    monkeypatch.setattr(J, "write_settings", lambda *a, **k: writes.append(a) or real(*a, **k))
    asked = []
    tone, lines = _Wire().dialog("journals.set_max_size", {"text": "2M"},
                                 lambda q: asked.append(q) or True, lambda s: None)
    # the master is inside the perimeter: the one question is the ceiling's warning
    assert len(asked) == 1 and asked[0].startswith(i18n.t("journals.max_size_warning", ceiling="X").split("X")[0])
    assert len(writes) == 1, (writes, tone, lines)


# --- a notepad's rights: the perimeter is checked by root ------------------------------------

@pytest.mark.parametrize("bare", ["notepads.setup", "notepads.set_rights", "notepads.repair"])
def test_a_notepads_rights_are_never_served_without_the_perimeter(bare):
    """The screen's own check runs in the child: root serves only the checked versions."""
    assert bare not in C.registry()
    assert C.answer(bare, {"answers": [], "lang": "en", "terminal": True})[:2] == ("err", "Refused")


@pytest.fixture
def rights(monkeypatch):
    """The notepads' writes replaced by a list: what root carried out."""
    done = []
    monkeypatch.setattr(N, "set_rights", lambda name, a, r, decl, t, record: done.append(("rights", name, a, r)) or a)
    monkeypatch.setattr(N, "repair", lambda name, decl, t, record: done.append(("repair", name)) or name)
    monkeypatch.setattr(N, "setup", lambda decl, t, record: done.append(("setup",)) or ["made"])
    monkeypatch.setattr(N, "plan", lambda decl: [])
    return done


def test_an_account_with_limited_sudo_is_refused_by_root(monkeypatch, rights):
    declare(master="alice", dave=["audit"], carol=["audit"])
    monkeypatch.setattr(team, "_actor", lambda: "dave")
    monkeypatch.setattr(team, "full_sudo", lambda account, **k: False)
    asked = []
    for op, kwargs in (("notepads.set_rights_asked", {"name": "carol", "changes": {"dave": 6}}),
                       ("notepads.repair_asked", {"name": "carol"}),
                       ("notepads.setup_asked", {})):
        assert _Wire().dialog(op, kwargs, asked.append, lambda s: None) is None
    assert rights == [] and asked == []
    assert [e["outcome"] for e in events("attempt")] == ["refused"] * 3


def test_outside_the_perimeter_root_asks_once_for_all_the_rights(monkeypatch, rights):
    declare(master="alice", dave=["audit"], carol=["audit"])
    monkeypatch.setattr(team, "_actor", lambda: "dave")
    monkeypatch.setattr(team, "full_sudo", lambda account, **k: True)
    asked = []
    done = _Wire().dialog("notepads.set_rights_asked", {"name": "carol", "changes": {"dave": 6, "alice": 0}},
                          lambda q: asked.append(q) or True, lambda s: None)
    assert done == ["dave", "alice"] and len(asked) == 1
    assert rights == [("rights", "carol", "dave", 6), ("rights", "carol", "alice", 0)]
    assert [e["outcome"] for e in events("attempt")] == ["confirmed"]


@pytest.mark.parametrize("actor", ["carol", "alice"])
def test_a_notepads_owner_or_the_master_is_not_asked(monkeypatch, rights, actor):
    declare(master="alice", carol=["audit"], dave=["audit"])
    monkeypatch.setattr(team, "_actor", lambda: actor)
    monkeypatch.setattr(team, "full_sudo", lambda account, **k: False)    # it would be refused if asked
    asked = []
    _Wire().dialog("notepads.repair_asked", {"name": "carol"}, asked.append, lambda s: None)
    _Wire().dialog("notepads.set_rights_asked", {"name": "carol", "changes": {"dave": 4}}, asked.append,
                   lambda s: None)
    assert asked == [] and rights == [("repair", "carol"), ("rights", "carol", "dave", 4)]
    assert events("attempt") == []


def test_the_owner_is_the_one_root_reads_not_the_one_the_child_names(monkeypatch, rights):
    """A member names their own notepad's owner as the author: root reads the author itself."""
    declare(master="alice", carol=["audit"], dave=["audit"])
    monkeypatch.setattr(team, "_actor", lambda: "dave")
    monkeypatch.setattr(team, "full_sudo", lambda account, **k: False)
    reply = C.answer("notepads.repair_asked", {"name": "carol", "actor": "carol", "answers": [], "lang": "en",
                                               "terminal": True})
    assert reply[:2] == ("err", "Refused") and rights == []


def test_setting_up_asks_the_perimeter_then_the_steps_and_makes_once(monkeypatch, rights):
    declare(master="alice", dave=["audit"])
    monkeypatch.setattr(team, "_actor", lambda: "dave")
    monkeypatch.setattr(team, "full_sudo", lambda account, **k: True)
    asked = []
    done = _Wire().dialog("notepads.setup_asked", {}, lambda q: asked.append(q) or True, lambda s: None)
    assert done == ["made"] and rights == [("setup",)]
    assert len(asked) == 2 and asked[1].startswith(i18n.t("team_tui.notepads_confirm", count=0))


def test_a_no_to_the_steps_makes_nothing(monkeypatch, rights):
    declare(master="alice")
    monkeypatch.setattr(team, "_actor", lambda: "alice")
    assert _Wire().dialog("notepads.setup_asked", {}, lambda q: False, lambda s: None) is None
    assert rights == []


# --- a notepad's edit is written by root, measured by root -----------------------------------

@pytest.fixture
def pad(tmp_path, monkeypatch):
    monkeypatch.setattr(N, "DIR", tmp_path)
    monkeypatch.setattr(N.os, "geteuid", lambda: 0)
    monkeypatch.setattr(N, "_EDITS", {})
    path = tmp_path / ("dave" + N.SUFFIX)
    path.write_text("before\n")
    recorded = []
    return path, (lambda kind, **d: recorded.append((kind, d))), recorded


def test_an_edit_is_written_with_roots_measures(pad):
    path, record, recorded = pad
    assert N.edit_begin("dave") == 7
    path.write_text("after, longer\n")
    os.utime(path, ns=(1, 10 ** 18))
    N.edit_done("dave", i18n.t, record)
    assert recorded == [("notepad", {"op": "edit", "notepad": "dave", "before": 7, "after": 14})]


def test_an_edit_that_did_not_begin_here_is_never_written(pad):
    path, record, recorded = pad
    path.write_text("claimed\n")
    N.edit_done("dave", i18n.t, record)
    assert recorded == []


def test_an_edit_that_wrote_nothing_is_never_written(pad):
    path, record, recorded = pad
    N.edit_begin("dave")
    N.edit_done("dave", i18n.t, record)
    assert recorded == []


# --- the entry points that split ------------------------------------------------------------

@pytest.mark.parametrize("args", [["--team"], ["--manage-team"], ["--journals"], ["--team-journal"]])
def test_a_team_screen_returns_what_the_child_returned(monkeypatch, args):
    from bob import __main__ as M
    monkeypatch.setattr(M, "_screen_split", lambda: 7)
    assert M.main(args + ["--lang=en"]) == 7


def test_the_split_happens_only_as_root_with_an_account_behind(monkeypatch):
    from bob import __main__ as M
    calls = []
    monkeypatch.setattr(C, "split", lambda identity, scope=None: calls.append(identity) or 5)
    monkeypatch.setattr("bob._sandbox._invoker_identity", lambda: (1003, 1003, [1003]))
    monkeypatch.setattr(M.os, "geteuid", lambda: 1000)
    assert M._screen_split() is None and calls == []
    monkeypatch.setattr(M.os, "geteuid", lambda: 0)
    assert M._screen_split() == 5 and calls == [(1003, 1003, [1003])]
    monkeypatch.setattr("bob._sandbox._invoker_identity", lambda: None)
    assert M._screen_split() is None


def test_root_or_the_child_of_a_split_may_ask_for_roots_operations(monkeypatch):
    monkeypatch.setattr(C.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(C, "_IN_CHILD", False)
    assert C.privileged() is False
    monkeypatch.setattr(C, "_IN_CHILD", True)
    assert C.privileged() is True
    monkeypatch.setattr(C, "_IN_CHILD", False)
    monkeypatch.setattr(C.os, "geteuid", lambda: 0)
    assert C.privileged() is True
