"""v0.59.0 (B-126 lot 1) — the nftables rule screen of bob --manage-config: the
closed catalogue reached with a in the script's view, each rule added to or
reverted from the file (checked by nft -c), the live apply only named here."""

from __future__ import annotations

import pytest

from bob import config_files as C
from bob import manage_logs as ml
from bob.tui import nftables_config as NFC
from tests.test_v0450_config_screen import _english, editor, ran, run, t  # noqa: F401 — the screen's fixtures
from tests.test_v0450_masters_screen import DOWN, ENTER, ESC  # noqa: F401

_OPEN = """\
#!/usr/sbin/nft -f
flush ruleset
table inet filter {
	chain input {
		type filter hook input priority 0; policy accept;
		tcp dport 80 accept
	}
	chain forward {
		type filter hook forward priority 0; policy accept;
	}
}
"""

# Only an output chain: nothing on input or forward to edit.
_NO_INPUT = """\
table inet filter {
	chain output {
		type filter hook output priority 0; policy accept;
	}
}
"""


_ARMED = {"token": "f" * 32, "how": "systemd", "seconds": 120, "code": 0, "last": ""}


def flat(scr):
    return [" ".join(f.split()) for f in scr.frames]


def seen(scr, text):
    return any(text in f for f in flat(scr))


@pytest.fixture
def nft(monkeypatch, tmp_path):
    """One nftables script, readable, service silent so the path falls back to
    it; nft present and reloads armed, not run."""
    conf = tmp_path / "nftables.conf"
    conf.write_text(_OPEN, encoding="utf-8")
    monkeypatch.setattr(C, "_NFTABLES_UNITS", (tmp_path / "absent.service",))
    monkeypatch.setattr(C, "_NFTABLES_CONF", conf)
    monkeypatch.setattr(C, "reload_command",
                        lambda tool: (None, "reload_nftables_armed") if tool == "nftables" else (None, "reload_unknown"))
    return conf


# --------------------------------------------------------------------------
# The file's view and the rule screen
# --------------------------------------------------------------------------

def test_the_file_view_offers_the_rule_screen_not_add_or_remove_a_file(nft):
    scr = run("8", ENTER, ESC, ESC, "q")
    files = scr.frames[1]                         # the one script, listed
    assert "n add file" not in files and "d remove file" not in files
    assert seen(scr, "add / revert")              # the rule screen offered in the file's view


def test_the_rule_screen_lists_the_catalogue_with_their_state(nft):
    scr = run("8", ENTER, "a", ESC, ESC, ESC, "q")
    rules = next(f for f in flat(scr) if "Input chain" in f)
    assert "Forward chain" in rules
    assert "Accept traffic on the loopback interface" in rules
    assert "in this file: absent" in rules


def test_a_rule_sheet_shows_what_why_and_danger(nft):
    scr = run("8", ENTER, "a", ENTER, ESC, ESC, ESC, ESC, "q")
    assert seen(scr, "Why: Local services and tools talk over")
    assert seen(scr, "Danger:")
    assert seen(scr, "This file: absent")


# --------------------------------------------------------------------------
# Adding a rule, the armed live apply, the refusals
# --------------------------------------------------------------------------

def test_adding_a_rule_writes_it_then_offers_the_live_apply_which_can_be_declined(nft, ran):
    # after the write, 'n' declines the live apply: the file holds at boot.
    scr = run("8", ENTER, "a", "a", "y", "n", ESC, ESC, ESC, "q")
    assert 'iif "lo" accept' in nft.read_text()
    assert seen(scr, "holds at the next boot")     # declined the live load
    assert not seen(scr, "Reload now")


def test_confirming_the_live_apply_loads_under_rollback_and_keeps(nft, ran, monkeypatch):
    from bob.tui import _chrome
    monkeypatch.setattr(_chrome, "ask_confirm", lambda *a, **k: True)      # accept the apply prompt
    calls = []
    monkeypatch.setattr(C, "apply_nftables_guarded",
                        lambda path, t, **k: calls.append(path) or _ARMED)
    monkeypatch.setattr(C, "rollback_keep", lambda token: True)
    scr = run("8", ENTER, "a", "a", "y", "y", ESC, ESC, ESC, "q")          # write, apply, keep
    assert calls == [str(nft)]                      # the managed script loaded live
    assert seen(scr, "loaded into the running firewall") or seen(scr, "Keep the loaded ruleset")
    assert seen(scr, "kept live")


def test_the_plain_edit_of_the_script_also_offers_the_live_apply(nft, ran, editor, monkeypatch):
    # e on the file (not the rule screen) → written → the same armed live apply.
    from bob.tui import _chrome
    editor("flush ruleset\ntable inet filter { chain input { } }\n")
    monkeypatch.setattr(_chrome, "ask_confirm", lambda *a, **k: False)     # decline the apply
    scr = run("8", ENTER, "e", ESC, ESC, "q")
    assert seen(scr, "holds at the next boot")      # the live apply was offered, then declined


def test_input_drop_asks_the_ssh_ports_and_keeps_the_way_in(nft, ran, monkeypatch):
    monkeypatch.setattr(ml, "_context_input", lambda *a, **k: "22")
    # input_drop is the fourth rule (loopback, conntrack, icmpv6_nd, input_drop).
    scr = run("8", ENTER, "a", DOWN, DOWN, DOWN, "a", "y", "n", ESC, ESC, ESC, "q")  # 'n' declines the apply
    written = nft.read_text()
    assert "policy drop;" in written
    assert "tcp dport 22 accept" in written and 'iif "lo" accept' in written
    assert scr                                     # drove the whole way out


def test_a_rule_with_no_base_chain_reads_so_and_a_refuses(nft, monkeypatch):
    nft.write_text(_NO_INPUT, encoding="utf-8")
    # input_drop (row 4) is unknown here: no input base chain.
    scr = run("8", ENTER, "a", DOWN, DOWN, DOWN, "a", ESC, ESC, ESC, "q")
    assert seen(scr, "in this file: no base chain")
    assert seen(scr, "No input base chain in this file")


# --------------------------------------------------------------------------
# _ask_ports, read apart from the screen
# --------------------------------------------------------------------------

def test_ask_ports_parses_a_space_or_comma_list(monkeypatch):
    monkeypatch.setattr(ml, "_context_input", lambda *a, **k: "22, 2222 443")
    assert NFC._ask_ports(None, t) == [22, 2222, 443]


def test_ask_ports_is_none_when_the_operator_backs_out(monkeypatch):
    monkeypatch.setattr(ml, "_context_input", lambda *a, **k: None)
    assert NFC._ask_ports(None, t) is None


def test_ask_ports_is_empty_when_nothing_valid_is_typed(monkeypatch):
    monkeypatch.setattr(ml, "_context_input", lambda *a, **k: "ssh please")
    assert NFC._ask_ports(None, t) == []
