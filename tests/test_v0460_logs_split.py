"""v0.46.0 (B-055 step 4, bloc C) — --manage-logs splits as the audit does.

Designed with the user (3 December 2026): what the child does as itself — its
reports, its configuration — needs no root; what root writes — a report's
notes, a note on the journal of fixes, the traces — is asked of root, which
checks it and decides the perimeter itself (whose notes they are is read from
the notes' journal, never sent). Operations run here through the real
``answer`` (JSON up, pickle down).
"""

from __future__ import annotations

import json
import os
import pickle

import pytest

from bob import _collector as C, annotations as A, i18n, journals as J, team, team_journal as TJ


class _Wire(C._Client):
    def __init__(self) -> None:
        self.sent: "list[dict]" = []

    def _exchange(self, op, kwargs):
        up = json.loads(json.dumps({"op": op, "kwargs": kwargs}))
        self.sent.append(up["kwargs"])
        return pickle.loads(pickle.dumps(C.answer(up["op"], up["kwargs"])))


def wire(op, **kwargs):
    up = json.loads(json.dumps({"op": op, "kwargs": kwargs}))
    return pickle.loads(pickle.dumps(C.answer(up["op"], up["kwargs"])))


@pytest.fixture(autouse=True)
def _english():
    before = i18n.current_lang()
    i18n.init("en")
    yield
    i18n.init(before)


@pytest.fixture
def report(tmp_path, monkeypatch):
    monkeypatch.setattr(A, "_JOURNAL_UID", os.geteuid())
    folder = tmp_path / "logs"
    folder.mkdir()
    r = folder / "bob_20261203_230000.log"
    r.write_text("report\n", encoding="utf-8")
    monkeypatch.setattr(A, "_report_folders", lambda: {str(folder.resolve())})
    return r


def declare(master="alice", **members):
    decl = team.Declaration(master=master, members={k: list(v) for k, v in members.items()})
    TJ.append("team", op="init", account=master, attributes=[], digest=team.write(decl))


def attempts():
    return [e.data for e in TJ.load().events if e.kind == "attempt"]


def as_actor(monkeypatch, name, full=False):
    monkeypatch.setattr(team, "_actor", lambda: name)
    monkeypatch.setattr(team, "full_sudo", lambda account, **k: full)


def dialog(op, kwargs, ask=lambda q: True):
    return _Wire().dialog(op, kwargs, ask, lambda s: None)


# --- a report's notes ---------------------------------------------------------------------------

def test_a_note_is_added_by_root_on_a_report_bob_lists(report):
    j = dialog("annotations.add_asked", {"report": str(report), "text": "seen"})
    assert [n.text for n in j.active] == ["seen"]


@pytest.mark.parametrize("where", ["elsewhere/bob_x.log", "logs/not_a_report.log", "logs/../logs/bob_x.log"])
def test_a_report_root_does_not_list_gets_no_note(report, tmp_path, where):
    target = tmp_path / where
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("x")
    reply = C.answer("annotations.add_asked", {"report": str(target), "text": "x", "answers": [],
                                               "lang": "en", "terminal": True})
    assert reply[0] == "err" and not A.note_path(target).exists()


def test_a_note_outside_the_perimeter_is_refused_by_root(monkeypatch, report):
    declare(master="alice", dave=["audit"])
    as_actor(monkeypatch, "dave")
    asked = []
    assert dialog("annotations.add_asked", {"report": str(report), "text": "x"}, asked.append) is None
    assert not A.note_path(report).exists() and asked == []
    assert [a["outcome"] for a in attempts()] == ["refused"]


def test_whose_notes_they_are_is_read_by_root(monkeypatch, report):
    """dave may withdraw his own notes (note), not alice's (note-autres)."""
    declare(master="alice", dave=["note"])
    as_actor(monkeypatch, "alice", full=True)
    monkeypatch.setattr(A, "operator", lambda: {"uid": 1001, "login": "alice"})
    A.add(report, "alice's")
    monkeypatch.setattr(A, "operator", lambda: {"uid": 1002, "login": "dave"})
    A.add(report, "dave's")
    as_actor(monkeypatch, "dave")
    assert dialog("annotations.withdraw_asked", {"report": str(report), "numbers": [1]}) is None
    assert dialog("annotations.withdraw_asked", {"report": str(report), "numbers": [2]}) is not None
    assert [n.number for n in A.load(report).active] == [1]
    assert [a["attribute"] for a in attempts()] == ["note-autres"]


def test_a_purge_needs_note_autres_even_for_ones_own(monkeypatch, report):
    declare(master="alice", dave=["note"])
    monkeypatch.setattr(A, "operator", lambda: {"uid": 1002, "login": "dave"})
    A.add(report, "dave's")
    as_actor(monkeypatch, "dave")
    assert dialog("annotations.purge_asked", {"report": str(report), "numbers": [1], "reason": "r"}) is None
    assert A.load(report).notes[0].purged is None


def test_an_empty_reason_comes_back_as_itself(report):
    A.add(report, "x")
    with pytest.raises(A.NoteError) as caught:
        dialog("annotations.purge_asked", {"report": str(report), "numbers": [1], "reason": "  "})
    assert caught.value.key == "no_reason"


def test_an_edit_outside_the_perimeter_asks_once_and_writes_once(monkeypatch, report):
    declare(master="alice", dave=["audit"])
    as_actor(monkeypatch, "dave", full=True)
    A.add(report, "first")
    asked = []
    dialog("annotations.edit_asked", {"report": str(report), "number": 1, "text": "second"},
           lambda q: asked.append(q) or True)
    assert len(asked) == 1 and [e["op"] for e in A.load(report).events] == ["add", "edit"]


# --- traces asked of root ---------------------------------------------------------------------

def test_a_deletion_is_traced_only_once_the_report_is_gone(report):
    before = len(J.load("admin").events)
    assert wire("journals.record_report_deleted", path=str(report))[0] == "err"      # still there
    report.unlink()
    assert wire("journals.record_report_deleted", path=str(report)) == ("ok", None)
    assert J.load("admin").events[-1].data["path"] == str(report)
    assert len(J.load("admin").events) == before + 1


@pytest.mark.parametrize("path", ["/etc/shadow", "relative/bob_x.log", "/tmp/not-a-report.log"])
def test_a_deletion_trace_names_only_a_report(path):
    assert wire("journals.record_report_deleted", path=path)[0] == "err"


def test_a_ceiling_trace_is_a_size(monkeypatch):
    assert wire("manage_logs.trace_ceiling", text="lots")[0] == "err"
    assert wire("manage_logs.trace_ceiling", text="2M") == ("ok", None)
    last = J.load("admin").events[-1].data
    assert (last["op"], last["value"]) == ("log_max_size", "2M")


# --- the journal of fixes -------------------------------------------------------------------------

def test_the_journal_of_fixes_and_its_verdict_are_read_by_root(monkeypatch):
    from bob import fix_witness as W
    monkeypatch.setattr(W, "verify", lambda journal: "root's verdict")
    reply = wire("fix_witness.load_verified")
    assert reply[0] == "ok" and reply[1][1] == "root's verdict"


def test_the_child_of_a_split_may_add_a_note_to_the_journal_of_fixes(monkeypatch):
    from bob.tui import fixlog
    from bob import fix_journal as FJ
    monkeypatch.setattr(FJ, "_JOURNAL_UID", os.geteuid() + 1)
    monkeypatch.setattr(C, "_IN_CHILD", False)
    assert fixlog._is_root() is False
    monkeypatch.setattr(C, "_IN_CHILD", True)
    assert fixlog._is_root() is True


# --- the entry point ------------------------------------------------------------------------------

def test_manage_logs_splits_without_a_scope(monkeypatch):
    from bob import __main__ as M
    seen = []
    monkeypatch.setattr(M, "require_root", lambda: None)
    monkeypatch.setattr(M, "_screen_split", lambda scope=None: seen.append(scope) or 7)
    assert M.main(["--manage-logs", "--lang=en"]) == 7
    assert seen == [None]


def test_the_fixes_screen_asks_root_for_the_journal(monkeypatch):
    from bob import fix_witness as W
    from bob.tui import fixlog
    monkeypatch.setattr(W, "load_verified", lambda: ("root's journal", "root's verdict"))
    assert fixlog._load() == ("root's journal", "root's verdict")


def test_an_empty_reason_is_refused_before_the_perimeter_is_asked(monkeypatch, report):
    declare(master="alice", dave=["note"])
    as_actor(monkeypatch, "dave", full=True)
    A.add(report, "x")
    asked = []
    with pytest.raises(A.NoteError):
        dialog("annotations.purge_asked", {"report": str(report), "numbers": [1], "reason": " "}, asked.append)
    assert asked == [] and attempts() == []


def test_the_screen_passes_a_report_as_a_path_and_root_gets_its_text(report):
    """Measured in a container (3 December 2026): the screen's Path was refused by JSON."""
    wire_ = _Wire()
    proxy = C._proxy(wire_, "annotations.add_asked", C.registry()["annotations.add_asked"])
    j = proxy(report, "seen", i18n.t, ask=lambda q: True, say=lambda s: None)
    assert [n.text for n in j.active] == ["seen"] and wire_.sent[0]["report"] == str(report)


def test_a_path_sent_to_a_plain_operation_travels_as_text(tmp_path):
    sent = []

    class _Rec(C._Client):
        def __init__(self):
            pass

        def call(self, op, kwargs):
            sent.append(kwargs)
            return None
    proxy = C._proxy(_Rec(), "journals.record_report_deleted", C.registry()["journals.record_report_deleted"])
    proxy(tmp_path / "bob_x.log")
    assert sent == [{"path": str(tmp_path / "bob_x.log")}]


# --- a tracked folder this account cannot reach (real Mint, 4 December 2026) ------------------

@pytest.fixture
def blocked(tmp_path, monkeypatch):
    """A report folder behind a parent this account cannot cross. Path.exists()
    raises on it, as Python 3.12 and 3.13 do, whichever Python runs the test."""
    from pathlib import Path
    if os.geteuid() == 0:
        pytest.skip("root crosses any folder")
    parent = tmp_path / "closed"
    (parent / "reports").mkdir(parents=True)
    (parent / "reports" / "bob_20261201_100000.log").write_text("report\n")
    real_exists = Path.exists

    def exists(self, *args, **kwargs):
        if str(self).startswith(str(parent) + os.sep):
            raise PermissionError(13, "Permission denied", str(self))
        return real_exists(self, *args, **kwargs)

    monkeypatch.setattr(Path, "exists", exists)
    parent.chmod(0)
    yield parent / "reports"
    parent.chmod(0o700)


def _plain(store, monkeypatch, capsys):
    from types import SimpleNamespace
    from bob import manage_logs as ML
    answers = iter(["q"])
    monkeypatch.setattr("builtins.input", lambda *a: next(answers))
    uc = SimpleNamespace(get=lambda k, d=None: store.get(k, d), set=lambda k, v: store.update({k: v}))
    assert ML._run_manage_logs_plain(uc, SimpleNamespace(no_color=True), i18n.t) == 0
    return capsys.readouterr().out


def test_a_folder_this_account_cannot_reach_is_said_unreadable_not_missing(blocked, tmp_path):
    from bob import manage_logs as ML
    t = i18n.t
    assert ML._present(blocked) is None and ML._reports_in(blocked) == []
    assert ML._dir_report_label(blocked, t) == t("manage_logs.dir_unreadable_by", user=ML._account())
    assert ML._present(tmp_path / "gone") is False
    assert ML._dir_report_label(tmp_path / "gone", t) == t("manage_logs.dir_missing")


def test_the_text_mode_says_a_tracked_folder_it_cannot_reach(blocked, tmp_path, monkeypatch, capsys):
    from bob import manage_logs as ML
    current = tmp_path / "current"
    current.mkdir()
    out = _plain({"log_dir": str(current), "log_dirs_extra": json.dumps([str(blocked)])}, monkeypatch, capsys)
    assert f"{blocked}  ({i18n.t('manage_logs.dir_unreadable_by', user=ML._account())})" in out


def test_the_text_mode_does_not_stop_on_a_current_folder_it_cannot_reach(blocked, monkeypatch, capsys):
    from bob import manage_logs as ML
    out = _plain({"log_dir": str(blocked)}, monkeypatch, capsys)
    assert i18n.t("manage_logs.dir_unreadable_by", user=ML._account()) in out
