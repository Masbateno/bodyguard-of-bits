"""v0.46.0 (B-055 step 4) — a screen's operations cross to root as intentions.

Designed with the user (3 December 2026): ``sudo bob --manage-…`` splits as the
audit does. A screen's operation says lines and may ask a question; neither a
function nor a terminal crosses. The child sends its language, the answers
already given and whether a person can be asked; root runs the operation with
its own ``t``, ``say`` and ``ask`` (replaying the answers), and with what it
supplies itself (``record``, ``decl``) — never taken from the child.

The wire is the real one in spirit: JSON up (what the child sends is read as
data), pickle down (from root, the trusted direction).
"""

from __future__ import annotations

import json
import pickle

import pytest

from bob import _collector as C, i18n
from bob.team import TeamError

#: What root did, per test: each write the fake operations make.
WRITES: "list[str]" = []


def talk(what: str, t, ask=None, say=None) -> str:
    """A screen's operation: says, asks twice, then writes once."""
    say(t("team.abandoned"))
    if not ask("first?"):
        return "no"
    say("between")
    second = ask("second?")
    WRITES.append(what)
    return f"done {what} {second}"


def no_terminal(t, ask=None, say=None) -> str:
    return "asked none" if ask is None else "would ask"


def supplied(t, say=None, record=None, decl=None) -> str:
    record("attempt", action="x")
    return f"declaration {decl!r}"


def refuse(t, say=None) -> None:
    say("before the refusal")
    raise TeamError("no_account", account="dave", cmd="useradd -m dave")


_OPS = {
    "test.talk": C.Op(__name__, "talk", {"what": lambda v: isinstance(v, str)}, dialog=True),
    "test.no_terminal": C.Op(__name__, "no_terminal", dialog=True),
    "test.supplied": C.Op(__name__, "supplied", dialog=True),
    "test.refuse": C.Op(__name__, "refuse", dialog=True),
    # An operation that declares, by mistake, a name root supplies itself.
    "test.mistake": C.Op(__name__, "supplied", {n: (lambda v: True) for n in C._ROOT_SUPPLIED}, dialog=True),
}


class _Wire(C._Client):
    """The child's client, its requests answered by the parent's real code."""

    def __init__(self) -> None:
        self.sent: "list[dict]" = []

    def _exchange(self, op, kwargs):
        up = json.loads(json.dumps({"op": op, "kwargs": kwargs}))
        self.sent.append(up["kwargs"])
        return pickle.loads(pickle.dumps(C.answer(up["op"], up["kwargs"])))


@pytest.fixture(autouse=True)
def _ops(monkeypatch):
    WRITES.clear()
    for name, op in _OPS.items():
        monkeypatch.setitem(C.registry(), name, op)
    before = i18n.current_lang()
    i18n.init("en")
    yield
    i18n.init(before)


def test_root_says_in_the_childs_language_and_the_child_says_it():
    i18n.init("fr")
    said, wire = [], _Wire()
    value = wire.dialog("test.talk", {"what": "w"}, lambda q: True, said.append)
    assert value == "done w True"
    assert said == ["Non faite — la tentative est inscrite au journal d'équipe.", "between"]
    assert all(s["lang"] == "fr" for s in wire.sent)


def test_each_question_is_asked_here_once_and_root_writes_once():
    asked, wire = [], _Wire()
    value = wire.dialog("test.talk", {"what": "w"}, lambda q: asked.append(q) or True, lambda s: None)
    assert asked == ["first?", "second?"] and value == "done w True"
    assert WRITES == ["w"]                                  # replayed twice, written once
    assert [s["answers"] for s in wire.sent] == [[], [True], [True, True]]


def test_a_no_stops_root_where_it_was_asked():
    wire = _Wire()
    assert wire.dialog("test.talk", {"what": "w"}, lambda q: False, lambda s: None) == "no"
    assert WRITES == []


def test_lines_already_said_are_not_said_again():
    said = []
    _Wire().dialog("test.talk", {"what": "w"}, lambda q: True, said.append)
    assert said.count("between") == 1


def test_without_anyone_to_ask_root_gets_no_ask(monkeypatch):
    monkeypatch.setattr(C, "_interactive", lambda: False)
    assert _Wire().dialog("test.no_terminal", {}, None, lambda s: None) == "asked none"
    monkeypatch.setattr(C, "_interactive", lambda: True)
    assert _Wire().dialog("test.no_terminal", {}, None, lambda s: None) == "would ask"


def test_root_supplies_the_record_and_the_declaration(monkeypatch):
    from bob import team
    recorded = []
    monkeypatch.setattr(team, "_record", lambda t, kind, say=None, **d: recorded.append((kind, d)))
    monkeypatch.setattr(team, "load", lambda: "root's declaration")
    assert _Wire().dialog("test.supplied", {}, None, lambda s: None) == "declaration \"root's declaration\""
    assert recorded == [("attempt", {"action": "x"})]


@pytest.mark.parametrize("name, value", [
    ("t", "x"), ("ask", True), ("say", "x"), ("record", "x"), ("decl", {"master": "eve"}),
])
def test_what_root_supplies_is_never_taken_from_the_child(name, value):
    for op in ("test.supplied", "test.mistake"):     # even declared by mistake as an argument
        reply = C.answer(op, {"answers": [], "lang": "en", "terminal": True, name: value})
        assert reply[:2] == ("err", "Refused") and name in reply[2], op   # refused, never called


@pytest.mark.parametrize("control", [
    {"lang": "en", "terminal": True},                                   # no answers
    {"answers": [], "terminal": True},                                  # no language
    {"answers": [], "lang": "en"},                                      # no terminal flag
    {"answers": [], "lang": "de", "terminal": True},                    # a language BOB has not
    {"answers": ["yes"], "lang": "en", "terminal": True},               # an answer that is not a bool
    {"answers": [True] * 9, "lang": "en", "terminal": True},            # more answers than any screen asks
    {"answers": [], "lang": "en", "terminal": "yes"},
])
def test_a_control_value_missing_or_wrong_is_refused(control):
    assert C.answer("test.talk", {"what": "w", **control})[0] == "err"
    assert WRITES == []


def test_an_argument_the_operation_does_not_take_is_refused():
    reply = C.answer("test.talk", {"what": "w", "path": "/etc/shadow", "answers": [True, True],
                                   "lang": "en", "terminal": True})
    assert reply[0] == "err" and WRITES == []


def test_a_teams_error_comes_back_as_itself():
    with pytest.raises(TeamError) as caught:
        _Wire().dialog("test.refuse", {}, None, lambda s: None)
    assert caught.value.key == "no_account" and caught.value.vars == {"account": "dave", "cmd": "useradd -m dave"}


def test_any_other_error_comes_back_as_a_failure():
    reply = ("raise", "builtins.SystemExit", "x", {})
    with pytest.raises(C.CollectionFailed):
        C._value(reply)


def test_the_proxy_keeps_ask_and_say_here_and_sends_the_rest(monkeypatch):
    import sys
    wire = _Wire()
    proxy = C._proxy(wire, "test.talk", _OPS["test.talk"])
    said = []
    assert proxy("w", lambda: "the child's t is not sent", ask=lambda q: True, say=said.append) == "done w True"
    assert all(set(s) == {"what", "answers", "lang", "terminal"} for s in wire.sent)
    assert said == ["Not carried out — the attempt is written to the team journal.", "between"]
    assert sys.modules[__name__].talk is talk                 # nothing replaced by building a proxy
