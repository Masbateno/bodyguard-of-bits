"""v0.45.0 — B-055 step 3: a member whose rules do not grant every command is refused.

Decided with the user (28 November 2026): outside the declared perimeter, an
account whose sudo or doas rules do not grant every command is refused (one
limited to BOB cannot get round it), so the perimeter is applied — refused and written; one that may run anything
is asked, as in 0.43.0; when it cannot be said, nothing is refused on a guess.

Measured on the real Fedora 44 (sudo 1.9.17p2, LC_ALL=C): an account limited to
BOB lists ``(root) /usr/local/bin/bob``; one in wheel ``(ALL) ALL``.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from bob import i18n, journals, team
from bob.team import Declaration


@pytest.fixture(autouse=True)
def _english():
    before = i18n.current_lang()
    i18n.init("en")
    yield
    i18n.init(before)


def _sudo(out, rc=0):
    return lambda args: SimpleNamespace(stdout=out, returncode=rc)


HEAD = "Matching Defaults entries for x on h:\n    env_reset\n\nUser x may run the following commands on h:\n"


@pytest.fixture
def as_root(monkeypatch):
    monkeypatch.setattr(team.os, "geteuid", lambda: 0)
    monkeypatch.setattr("bob._privilege.privilege_prefix", lambda: "sudo")


def test_only_bob_is_not_full(as_root):
    assert team.full_sudo("x", _run=_sudo(HEAD + "    (root) /usr/local/bin/bob\n")) is False


@pytest.mark.parametrize("rule", ["(ALL) ALL", "(ALL : ALL) ALL", "(root) NOPASSWD: ALL",
                                  "(ALL) ALL, !/usr/bin/su", "(root) /usr/local/bin/bob, ALL"])
def test_a_rule_that_allows_all_is_full(as_root, rule):
    assert team.full_sudo("x", _run=_sudo(HEAD + f"    {rule}\n")) is True


@pytest.mark.parametrize("rule", ["(root) /bin/bash", "(root) /usr/bin/vim, /usr/bin/systemctl"])
def test_limited_rules_not_naming_bob_are_not_full_either(as_root, rule):
    """Review 4 (29 November 2026): the refusal holds for any rule set without
    ALL — not only one limited to BOB — so its text says "only some commands",
    never "only BOB"; BOB does not judge whether such a command gives root."""
    assert team.full_sudo("x", _run=_sudo(HEAD + f"    {rule}\n")) is False


def test_the_refusal_text_does_not_claim_only_bob():
    for lang in ("en", "fr"):
        i18n.init(lang)
        for key in ("team.refused", "team_mail.outcome.refused"):
            text = i18n.t(key, account="dave")
            assert "BOB" not in text, (lang, key, text)
    i18n.init("en")


def test_an_all_on_a_wrapped_line_is_still_full(as_root):
    out = HEAD + "    (root) /usr/local/bin/bob, /usr/bin/systemctl,\n        /usr/bin/journalctl, ALL\n"
    assert team.full_sudo("x", _run=_sudo(out)) is True


def test_not_allowed_at_all_is_not_full(as_root):
    assert team.full_sudo("x", _run=_sudo("User x is not allowed to run sudo on h.\n", 1)) is False


def test_an_answer_that_cannot_be_read_refuses_nothing(as_root):
    assert team.full_sudo("x", _run=_sudo("sudo: unexpected\n", 1)) is None


def test_without_root_sudo_is_never_spawned(monkeypatch):
    monkeypatch.setattr(team.os, "geteuid", lambda: 1000)
    assert team.full_sudo("x", _run=lambda a: pytest.fail("sudo spawned")) is None


@pytest.mark.parametrize("conf, full", [
    ("permit alice as root\n", True),
    ("permit nopass alice\n", True),
    ("permit alice as root cmd /usr/local/bin/bob\n", False),
    ("permit :wheel\n", True),               # alice is in wheel below
    ("permit bob2\n", False),
    ("# permit alice\n", False),
    ("permit alice as nobody\n", False),
])
def test_doas_rules(monkeypatch, conf, full):
    import grp
    monkeypatch.setattr(team.os, "geteuid", lambda: 0)
    monkeypatch.setattr("bob._privilege.privilege_prefix", lambda: "doas")
    monkeypatch.setattr(grp, "getgrall", lambda: [SimpleNamespace(gr_name="wheel", gr_mem=["alice"])])
    assert team.full_sudo("alice", _read=lambda: conf) is full


@pytest.fixture
def outside(monkeypatch):
    decl = Declaration(master="boss", members={"alice": ["note"]})
    monkeypatch.setattr(team, "load", lambda: decl)
    monkeypatch.setattr(team, "_check_declaration", lambda *a, **k: None)
    monkeypatch.setattr(team, "_actor", lambda: "alice")
    recorded = []
    monkeypatch.setattr(team, "_record", lambda t, kind, say=None, **d: recorded.append((kind, d)))
    return recorded


def test_only_bob_outside_the_perimeter_is_refused_and_written(outside, monkeypatch):
    monkeypatch.setattr(team, "full_sudo", lambda account: False)
    said = []
    asked = []
    assert team.gate("audit", "audit", i18n.t, ask=lambda q: asked.append(q) or True, say=said.append) is False
    assert asked == []                                    # not asked: refused
    assert outside[-1][1]["outcome"] == "refused"
    assert any("may run only some commands as root" in s for s in said)


@pytest.mark.parametrize("full", [True, None])
def test_full_sudo_or_unknown_is_asked_as_before(outside, monkeypatch, full):
    monkeypatch.setattr(team, "full_sudo", lambda account: full)
    assert team.gate("audit", "audit", i18n.t, ask=lambda q: True, say=lambda s: None) is True
    assert outside[-1][1]["outcome"] == "confirmed"


def test_inside_the_perimeter_nothing_is_asked_or_refused(outside, monkeypatch):
    monkeypatch.setattr(team, "full_sudo", lambda account: pytest.fail("not asked inside"))
    assert team.gate("note", "note_add", i18n.t, ask=lambda q: pytest.fail("asked"), say=lambda s: None)


def test_a_refusal_is_said_in_the_journal():
    from bob import _names
    event = journals.Event(number=1, kind="attempt", at="", who={},
                           data={"outcome": "refused", "action": "audit", "attribute": "audit"})
    assert _names.plain(journals.event_text(event, i18n.t)).startswith("outside the declared perimeter, refused")


def test_doas_rules_in_doas_d_are_read(monkeypatch, tmp_path):
    """Measured on the real Alpine 3.24.2: ``permit persist :wheel`` lives in
    /etc/doas.d/20-wheel.conf, not in /etc/doas.conf."""
    import builtins
    import glob
    files = {"/etc/doas.conf": "# empty\n", "/etc/doas.d/20-wheel.conf": "permit persist :wheel\n"}
    real_open = builtins.open
    monkeypatch.setattr(glob, "glob", lambda pattern: ["/etc/doas.d/20-wheel.conf"])
    monkeypatch.setattr(builtins, "open", lambda path, *a, **k: __import__("io").StringIO(files[path])
                        if path in files else real_open(path, *a, **k))
    assert "permit persist :wheel" in team._read_doas_rules()
