"""v0.48.0 (B-071) — the assisted edit's screens in bob --manage-config: a in
an sshd file's view (the form, the review, the write, the reload with the
timed rollback), a in an ssh file's view (Host blocks), t on the home (the
delay). Every command faked; the fake screen raises when its keys run out."""

from __future__ import annotations

import pytest

from bob import config_files as C
from bob import config_rollback as R
from bob import journals as J
from bob import ssh_keys
from bob.tui import ssh_assist as SA
from tests.test_v0450_config_screen import _english, run, t  # noqa: F401 — the screen's fixture
from tests.test_v0450_masters_screen import DOWN, ENTER, ESC, _Curses, _KeysRanOut, _Screen, keys
from tests.test_v0480_ssh_knowledge_screen import tools  # noqa: F401 — sshd and ssh faked


@pytest.fixture(autouse=True)
def caller(monkeypatch):
    """The account BOB acts for, and every account's keys: never the host's."""
    monkeypatch.setattr(SA, "_caller", lambda: ("ann", {"ann"}))
    counts = {"ann": 1, "bob": 1}
    monkeypatch.setattr(ssh_keys, "allowed_counts", lambda: dict(counts))
    # sshd -t, ssh -G and systemctl: faked (sshd -t accepts every text).
    monkeypatch.setattr(C, "_run", lambda argv, *, err_only=False: (0, ""))
    # v0.50.0 — the form colours the applied values from the audit's
    # findings: never the host's (tests/test_v0500_columns.py fakes them).
    monkeypatch.setattr(C, "findings", lambda tool, t: [])
    return counts


@pytest.fixture
def armed(monkeypatch):
    """sshd reloadable; the timer faked, the reload recorded."""
    calls = []
    monkeypatch.setattr(C, "reload_command", lambda tool: (["systemctl", "reload", "ssh.service"], ""))
    monkeypatch.setattr(R, "_start", lambda token, seconds: calls.append(("armed", seconds)) or "systemd")
    monkeypatch.setattr(C, "_run", lambda argv, *, err_only=False: (
        calls.append(tuple(argv)) if "reload" in argv else None) or (0, ""))
    return calls


def flat(scr):
    return [" ".join(f.split()) for f in scr.frames]


def ops():
    return [e.data["op"] for e in J.load("admin").events if e.kind == "config_file"]


def form(*more):
    """Home → ssh → files → sshd_config → a, then *more*."""
    return ("1", "1", ENTER, "a") + more


def leave():
    return (ESC, ESC, ESC, "q")


def test_a_shows_the_form_by_groups_with_what_is_measured():
    scr = run(*form(ESC), *leave())
    shown = next(f for f in flat(scr) if "Assisted edit" in f and "Who may log in" in f)
    for group in ("How they log in", "Forwarding", "Limits", "Where sshd listens"):
        assert group in shown
    assert "1 PermitRootLogin this file: — · applied: no · default: prohibit-password" in shown
    rows, picks = SA.server_rows(t, "Port 22\n", {}, None, None)
    assert "Not offered here, read only: Ciphers, MACs, KexAlgorithms" in rows[-1][0]
    assert [d.name for d in picks][:2] == ["PermitRootLogin", "AllowUsers"] and len(picks) == 22
    view = next(f for f in flat(scr) if "a assisted" in f)
    assert "i directive" in view and "e edit" in view


def test_the_applied_value_is_root_s_measure(monkeypatch):
    # Measured on Ubuntu 26.04 (5 December 2026): as the calling account,
    # 50-cloud-init.conf (0600 root) made sshd -T fail; under sudo bob the form
    # asks root (applied_host), never sshd -T as the account.
    from bob import ssh_knowledge as K
    monkeypatch.setattr(K, "applied_host", lambda: K.Measure(True, {"permitrootlogin": ["prohibit-password"]}))
    monkeypatch.setattr(K, "applied", lambda main: pytest.fail("sshd -T as the calling account"))
    scr = run(*form(ESC), *leave())
    shown = next(f for f in flat(scr) if "Assisted edit" in f and "Who may log in" in f)
    assert "1 PermitRootLogin this file: — · applied: prohibit-password" in shown


def test_an_unmeasured_applied_value_is_said_on_every_field_and_above_them(tools):
    answers, _calls = tools
    answers["-T -f"] = (255, "", "/etc/ssh/sshd_config.d/50-cloud-init.conf: Permission denied\n")
    scr = run(*form(ESC), *leave())
    shown = next(f for f in flat(scr) if "Assisted edit" in f and "Who may log in" in f)
    assert "Not measured: sshd -T failed" in shown
    assert shown.index("Not measured: sshd -T failed") < shown.index("1 PermitRootLogin")
    assert "1 PermitRootLogin this file: — · applied: — · default: prohibit-password" in shown


def test_the_form_s_long_lines_are_wrapped_never_cut_and_unprinted_values_said():
    # Measured on the workstation (5 December 2026): the intro and a long
    # field were cut at the screen's edge; AllowUsers, which sshd -T does not
    # print when unset, showed no applied value at all.
    scr = run(*form(ESC), *leave())
    shown = next(f for f in flat(scr) if "Assisted edit" in f and "Who may log in" in f)
    assert "Lines in Match blocks are kept as they are." in shown
    assert "2 AllowUsers this file: — · applied: — · default: —" in shown


def test_the_last_field_shows_whole_with_the_lines_that_close_the_form():
    scr = run(*form("G", ESC), *leave())
    last = [f for f in flat(scr) if "22 LogLevel" in f][-1]
    assert "22 LogLevel this file: — · applied: — · default: —" in last
    assert "Not offered here, read only: Ciphers, MACs, KexAlgorithms, HostKeyAlgorithms" in last


def test_a_value_changed_is_reviewed_then_written_before_the_first_match(tools):
    C._SSHD_CONFIG.write_text("Port 22\nInclude sshd_config.d/*.conf\nMatch User x\n  X11Forwarding yes\n")
    scr = run(*form(ENTER, "G", ENTER, "w", "y"), *leave())
    assert C._SSHD_CONFIG.read_text() == ("Port 22\nInclude sshd_config.d/*.conf\nPermitRootLogin no\n\n"
                                         "Match User x\n  X11Forwarding yes\n")
    review = next(f for f in flat(scr) if "What BOB will write in" in f)
    assert "+PermitRootLogin no" in review
    assert f"PermitRootLogin: no ({C._SSHD_CONFIG}:3)" in review
    assert ops() == ["edit"]
    assert any("No timed rollback: BOB cannot reload sshd here." in f for f in flat(scr))


def test_a_value_beaten_by_a_drop_in_read_first_is_said():
    # X11Forwarding: 50-x.conf (read at the Include, before the main file's
    # own lines) says no; setting yes in the main file has no effect.
    keys_ = form(*[DOWN] * 9, ENTER, "g", ENTER, "w", ESC, ESC, "y")
    scr = run(*keys_, *leave())
    review = next(f for f in flat(scr) if "What BOB will write in" in f)
    drop = C._SSH_DIR / "sshd_config.d" / "50-x.conf"
    assert f"X11Forwarding: no — {drop}:1 is read first and wins: this change will have no effect." in review
    assert C._SSHD_CONFIG.read_text() == "Port 22\nInclude sshd_config.d/*.conf\n"     # left: nothing written


def test_a_closed_value_is_chosen_in_its_list_never_typed():
    # v0.50.0 (asked by the user, 11 December 2026) — the values the manual
    # lists, the current one said; Esc chooses nothing, the form stays.
    C._SSHD_CONFIG.write_text("PermitRootLogin prohibit-password\n")
    scr = run(*form(ENTER, ESC, ESC), *leave())
    pick = next(f for f in flat(scr) if "PermitRootLogin: the values it takes" in f)
    for value in ("1 yes", "2 prohibit-password (current)", "3 forced-commands-only", "4 no"):
        assert value in pick
    assert C._SSHD_CONFIG.read_text() == "PermitRootLogin prohibit-password\n"


def test_the_edit_jump_opens_the_server_form_on_the_named_directive():
    # v0.59.0 (B-124 lot 4) — reached from an audit finding, the form opens
    # with the cursor already on the directive: Enter edits that one, not the
    # first row. X11Forwarding (row 10) stands in for any non-first directive.
    C._SSHD_CONFIG.write_text("Port 22\n")
    f = next(g for g in C.files("ssh") if g.kind == "sshd")
    scr = _Screen(keys(ENTER, ESC, ESC))        # Enter the positioned row, Esc the picker, Esc the form
    SA.server_form(scr, _Curses, t, False, f, "Port 22\n", start="x11forwarding")
    frames = flat(scr)
    assert any("X11Forwarding: the values it takes" in x for x in frames)
    assert not any("PermitRootLogin: the values it takes" in x for x in frames)


def test_the_server_form_without_a_start_opens_on_the_first_directive():
    # The control: no pont, the cursor stays on row 1 (PermitRootLogin).
    C._SSHD_CONFIG.write_text("Port 22\n")
    f = next(g for g in C.files("ssh") if g.kind == "sshd")
    scr = _Screen(keys(ENTER, ESC, ESC))
    SA.server_form(scr, _Curses, t, False, f, "Port 22\n")
    frames = flat(scr)
    assert any("PermitRootLogin: the values it takes" in x for x in frames)
    assert not any("X11Forwarding: the values it takes" in x for x in frames)


def test_the_file_view_opens_the_assist_positioned_when_a_start_is_given():
    # v0.59.0 (B-124 lot 4) — _file reached from the audit edits list: the
    # assist opens once, on the directive, before the file view itself.
    from bob.tui import config as cfg
    C._SSHD_CONFIG.write_text("Port 22\n")
    f = next(g for g in C.files("ssh") if g.kind == "sshd")
    scr = _Screen(keys(ENTER, ESC, ESC, ESC))   # picker on the row, Esc the form twice, Esc the file view
    cfg._file(scr, _Curses, t, False, f, start="x11forwarding")
    assert any("X11Forwarding: the values it takes" in x for x in flat(scr))


def test_keys_only_without_a_key_of_one_s_own_cannot_be_written(caller):
    caller["ann"] = 0
    C._SSHD_CONFIG.write_text("PasswordAuthentication yes\n")
    # PasswordAuthentication: the 6th field; y is not offered on the review.
    scr = run(*form(*[DOWN] * 5, ENTER, "G", ENTER, "w", ESC, ESC, "y"), *leave())
    review = next(f for f in flat(scr) if "What BOB will write in" in f)
    assert "Keys only, and ann has no key in its authorized_keys" in review
    assert "Not written: a change above would cut your access" in review
    assert "y confirm" not in review
    assert C._SSHD_CONFIG.read_text() == "PasswordAuthentication yes\n"


def test_other_accounts_without_a_key_ask_their_own_confirmation(caller):
    caller["bob"] = 0
    C._SSHD_CONFIG.write_text("PasswordAuthentication yes\n")
    scr = run(*form(*[DOWN] * 5, ENTER, "G", ENTER, "w", "y", "n"), *leave())
    assert any("bob will no longer log in by SSH: write it anyway?" in f for f in flat(scr))
    assert C._SSHD_CONFIG.read_text() == "PasswordAuthentication yes\n"     # n: not written


def test_the_reload_arms_the_rollback_first_and_y_keeps_the_change(armed):
    scr = run(*form(ENTER, "G", ENTER, "w", "y", "y", "y"), *leave())
    assert armed == [("armed", 120), ("systemctl", "reload", "ssh.service")]
    keep = next(f for f in flat(scr) if "Open a NEW SSH connection" in f)
    assert "y confirm" in keep and "n former text now" in keep
    assert "PermitRootLogin no" in C._SSHD_CONFIG.read_text()
    assert not list(R.STATE_DIR.glob("*.json"))
    assert ops() == ["edit", "rollback_armed", "reload", "rollback_kept"]


def test_the_keep_screen_is_titled_by_the_rollback_not_the_form(armed):
    # e and a restored copy come to this screen too (measured on Ubuntu
    # 26.04, 5 December 2026: "Assisted edit" after e).
    scr = run(*form(ENTER, "G", ENTER, "w", "y", "y", "y"), *leave())
    keep = next(f for f in flat(scr) if "Open a NEW SSH connection" in f)
    assert f"{C._SSHD_CONFIG} › Timed rollback" in keep
    assert f"{C._SSHD_CONFIG} › Assisted edit" not in keep


def test_root_s_answer_lost_is_said_never_a_crash(monkeypatch):
    # A refused request, a collector gone: an OSError in the child (measured on
    # Ubuntu 26.04: the screen fell back to the text listing, exit 0).
    def lost(*a, **kw):
        raise OSError(0, "CollectorGone: the root collector ended")
    monkeypatch.setattr(C, "reload_command", lambda tool: (["systemctl", "reload", "ssh.service"], ""))
    monkeypatch.setattr(C, "reload_guarded", lost)
    f = next(g for g in C.files("ssh") if g.path == C._SSHD_CONFIG)
    said = SA.guarded_reload(_Screen(keys("y")), _Curses, t, False, f, "written.")
    assert "written. The request to root failed (" in said
    assert "whether the timed rollback was armed and sshd reloaded is not known" in said
    assert "systemctl list-timers 'bob-rollback-*'" in said


def test_n_gives_the_former_text_back_at_once(armed):
    before = C._SSHD_CONFIG.read_text()
    scr = run(*form(ENTER, "G", ENTER, "w", "y", "y", "n"), *leave())
    assert C._SSHD_CONFIG.read_text() == before
    assert any("The former text of" in f and "is back, sshd reloaded." in f for f in flat(scr))
    assert ops() == ["edit", "rollback_armed", "reload", "rollback"]


def test_esc_on_the_keep_screen_leaves_the_rollback_to_its_time(armed):
    scr = run(*form(ENTER, "G", ENTER, "w", "y", "y", ESC), *leave())
    assert len(list(R.STATE_DIR.glob("*.json"))) == 1
    assert any("Left without an answer: the former text comes back at" in f for f in flat(scr))


def test_a_file_changed_since_the_form_read_it_is_never_overwritten():
    f = next(g for g in C.files("ssh") if g.path == C._SSHD_CONFIG)
    C._SSHD_CONFIG.write_text("Port 2222\n")          # changed after the form read "Port 22"
    out, _said = SA._write(_Screen(keys()), _Curses, t, f, "Port 22\n", "Port 22\nPermitRootLogin no\n")
    assert out.kind == "editor" and C._SSHD_CONFIG.read_text() == "Port 2222\n"
    assert SA._after_write(_Screen(keys()), _Curses, t, False, f, out, []).startswith(
        f"✖ {C._SSHD_CONFIG} changed since the form read it: nothing written.")


def test_leaving_a_form_with_changes_asks_first():
    scr = run(*form(ENTER, "G", ENTER, ESC, "n", ESC, "y"), *leave())
    assert any("Leave the form? Its 1 change(s) are not written." in f for f in flat(scr))
    assert "PermitRootLogin" not in C._SSHD_CONFIG.read_text()


def test_the_form_never_asks_one_key_more():
    from bob.tui import config as screen
    with pytest.raises(_KeysRanOut):
        screen.run(_Screen(keys(*form())), None, t)


# -- the client ------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _home(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))       # the copies of the account's own files


def _own(tmp_path, text):
    own = tmp_path / "home" / ".ssh" / "config"
    own.parent.mkdir(exist_ok=True)
    own.write_text(text)
    own.chmod(0o600)
    return next(f for f in C.files("ssh") if f.path == own)


def _assist(f, *items):
    scr = _Screen(keys(*items))
    status = SA.assist(scr, _Curses, t, False, f, f.path.read_text())
    return scr, status


def test_a_new_host_block_goes_before_host_star(tmp_path):
    f = _own(tmp_path, "Host *\n    ServerAliveInterval 30\n")
    scr, status = _assist(f, "n", *"db", ENTER, DOWN, ENTER, *"192.0.2.20", ENTER, "w", "y")
    assert f.path.read_text() == "Host db\n    HostName 192.0.2.20\n\nHost *\n    ServerAliveInterval 30\n"
    assert status.startswith("✔")
    blocks = next(x for x in flat(scr) if "Host blocks" in x)
    assert "1 Host *" in blocks


def test_hostname_s_default_is_the_destination_and_the_own_file_s_review_says_as_you(tmp_path):
    f = _own(tmp_path, "Host web\n    User x\n")
    scr, _status = _assist(f, ENTER, "w", ESC, ESC, ESC)
    form_ = next(x for x in flat(scr) if "2 HostName" in x)
    assert "2 HostName this file: — · default: the destination typed" in form_ and "kb.invalid" not in form_
    scr, _status = _assist(f, ENTER, DOWN, DOWN, ENTER, "\b", *"y", ENTER, "w", ESC, ESC, "y", ESC)
    review = next(x for x in flat(scr) if "What BOB will write in" in x)
    assert "y writes it as you: the file is read again" in review and "ssh -G checks the text" in review
    assert "root reads" not in review


def test_a_host_block_s_fields_changed_on_their_lines(tmp_path):
    f = _own(tmp_path, "Host web\n    HostName 192.0.2.10\n    User deploy\n")
    _scr, _status = _assist(f, ENTER, DOWN, DOWN, ENTER, *("\b" * 6), *"admin", ENTER, "w", "y")
    assert f.path.read_text() == "Host web\n    HostName 192.0.2.10\n    User admin\n"


def test_the_blocks_screen_never_asks_one_key_more(tmp_path):
    f = _own(tmp_path, "Host web\n    User x\n")
    with pytest.raises(_KeysRanOut):
        _assist(f, ENTER)


# -- the delay -----------------------------------------------------------------------

def test_t_on_the_home_sets_the_rollback_s_delay():
    home = run("q").frames[0]
    assert "Timed rollback after sshd's reload (every sshd file written here): 120 s (t changes it)." in home
    assert "t rollback delay" in home
    run("t", "5", "q")                                    # 5: 300 s
    assert C.load_settings().rollback == 300
    assert ops() == ["rollback_delay"]
