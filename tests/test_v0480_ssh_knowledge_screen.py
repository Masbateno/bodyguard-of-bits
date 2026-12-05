"""v0.48.0 (B-070) — the knowledge base's screens in bob --manage-config: entry
5 of the ssh menu (the index, then a directive's panel), and i in the view of
an sshd or ssh file. Every command faked; the fake screen raises when its keys
run out."""

from __future__ import annotations

import pytest

from bob import config_files as C
from bob import ssh_knowledge as K
from tests.test_v0450_config_screen import _english, run, t  # noqa: F401 — the screen's fixture
from tests.test_v0450_masters_screen import DOWN, ENTER, ESC, _KeysRanOut, _Screen, keys


@pytest.fixture(autouse=True)
def tools(monkeypatch):
    """sshd and ssh as BOB would find them, answering from *answers*."""
    answers = {"-T -f /dev/null": (0, "permitrootlogin prohibit-password\nx11forwarding no\n", ""),
               "-T -f": (0, "permitrootlogin no\nx11forwarding no\n", ""),
               "-G": (0, "forwardagent no\n", ""),
               "-V": (0, "", "OpenSSH_9.9p1, OpenSSL 3.0\n"),
               "-t": (0, "", "")}
    calls = []

    def fake(argv):
        calls.append(list(argv))
        if argv[0] == "ssh-keygen":
            open(argv[argv.index("-f") + 1], "w").close()
            return (0, "", "")
        joined = " ".join(argv[1:])
        for key in sorted(answers, key=len, reverse=True):
            if joined.startswith(key):
                reply = answers[key]
                return reply(argv) if callable(reply) else reply
        return (0, "", "")
    monkeypatch.setattr(K, "_run", fake)
    monkeypatch.setattr(K, "_binary", lambda side: "/usr/sbin/sshd" if side == "sshd" else "/usr/bin/ssh")
    monkeypatch.setattr("bob.cis_refs.host_benchmark", lambda: None)     # never the host's os-release
    return answers, calls


PGDN = 1004


def flat(scr):
    return [" ".join(f.split()) for f in scr.frames]


def panel(scr) -> str:
    """Every frame of the panels shown, scrolled ones included (40 rows)."""
    return " ".join(f for f in flat(scr) if "› Directives ›" in f)


def test_entry_5_lists_the_base_and_opens_a_directive_s_panel():
    scr = run("1", "5", ENTER, ESC, ESC, ESC, "q")
    frames = flat(scr)
    index = next(f for f in frames if "Server — sshd_config (41 directives)" in f)
    assert "Client — ssh_config (21 directives)" in index or "1 PermitRootLogin" in index
    assert "Enter" in index or "⏎" in index
    panel = next(f for f in frames if "General knowledge — sshd_config(5)" in f)
    assert "PermitRootLogin — server (sshd_config)" in panel
    assert "Measured on this host, now" in panel
    assert "Default of this version: prohibit-password (sshd -T -f /dev/null)" in panel
    assert "Applied: no (sshd -T)" in panel
    assert "Version: OpenSSH_9.9p1 (sshd -V)" in panel
    # Wrapped, never cut at the screen's edge (150 columns here).
    assert "check another account logs in and gains root (sudo, doas) before reloading sshd." in panel


def test_the_index_moves_to_a_client_directive():
    scr = run("1", "5", *([DOWN] * 42), ENTER, ESC, ESC, ESC, "q")
    before = [f for f in flat(scr) if "Client — ssh_config" in f or "43 Match" in f]
    assert any("43 Match" in f for f in before)          # the cursor's row scrolled into view
    panel = next(f for f in flat(scr) if "General knowledge — ssh_config(5)" in f)
    assert "client (ssh_config)" in panel
    assert "Applied: depends on the destination: ssh -G <destination> prints it." in panel


def test_i_in_an_sshd_file_opens_the_panel_of_the_line_typed(tools, monkeypatch):
    C._SSHD_CONFIG.write_text("Include sshd_config.d/*.conf\nPermitRootLogin yes\n")
    (C._SSH_DIR / "sshd_config.d" / "50-x.conf").write_text("PermitRootLogin no\n")
    scr = run("1", "1", ENTER, "i", *"2", ENTER, PGDN, PGDN, ESC, ESC, ESC, ESC, "q")
    frames = flat(scr)
    view = next(f for f in frames if "i directive" in f)
    assert "e edit" in view and "c copies" in view
    panel = globals()["panel"](scr)
    assert f"▶ {C._SSHD_CONFIG}:2 PermitRootLogin yes" in panel
    assert f"no effect: {C._SSH_DIR / 'sshd_config.d' / '50-x.conf'}:1 comes first" in panel
    assert f"sshd -t on {C._SSHD_CONFIG}:2 alone: accepted." in panel
    _answers, calls = tools
    checked = [c for c in calls if c[1:2] == ["-t"]]
    assert len(checked) == 1


def test_a_line_flush_left_after_a_host_line_is_said_in_its_block(tmp_path):
    # Measured on the workstation (5 December 2026): "ForwardAgent no" written
    # flush left after "Host x" read as a global line; ssh reads it in Host x.
    own = tmp_path / "home" / ".ssh" / "config"
    own.parent.mkdir(exist_ok=True)
    own.write_text("Host x\n  ForwardAgent yes\nForwardAgent no\n")
    own.chmod(0o600)
    files = [g for g in C.files("ssh") if g.path == own]
    assert files, "the account's ~/.ssh/config is listed"
    read = K.reading("ssh", C.files("ssh"), C.read_text)
    f = K.facts("ssh", "ForwardAgent", read)
    from bob.tui import ssh_knowledge as SK
    text = " ".join(ln for ln, _kind in SK.panel_lines(t, f, []))
    assert f"no effect: {own}:2 comes first (in “Host x”)" in text


def test_a_line_number_out_of_range_or_a_comment_is_refused():
    C._SSHD_CONFIG.write_text("# a comment\nPort 22\n")
    scr = run("1", "1", ENTER, "i", *"9", ENTER, "i", *"1", ENTER, "i", *"x", ENTER, ESC, ESC, ESC, "q")
    frames = flat(scr)
    assert any("“9” is not a line number (1-2)." in f for f in frames)
    assert any("Line 1 sets no directive (blank or comment)." in f for f in frames)
    assert any("“x” is not a line number (1-2)." in f for f in frames)


def test_i_is_not_offered_on_a_file_of_another_tool(monkeypatch, tmp_path):
    (tmp_path / "home" / ".bashrc").write_text("export A=1\n")
    scr = run("2", ENTER, "i", ESC, ESC, "q")
    view = next(f for f in flat(scr) if "e edit" in f and ".bashrc" in f)
    assert "i directive" not in view


def test_a_disagreement_between_sshd_and_the_lines_read_is_said(tools):
    answers, _calls = tools
    C._SSHD_CONFIG.write_text("PermitRootLogin yes\n")
    answers["-T -f"] = (0, "permitrootlogin no\n", "")
    scr = run("1", "1", ENTER, "i", *"1", ENTER, PGDN, PGDN, ESC, ESC, ESC, ESC, "q")
    assert "sshd applies no; the lines BOB read give yes: the two differ." in panel(scr)


def test_sshd_refusing_t_is_said_with_its_words_and_the_record_of_the_same_version(tools):
    answers, _calls = tools
    refusal = (255, "", "Missing privilege separation directory: /run/sshd\n")
    answers["-T -f /dev/null"] = refusal
    answers["-T -f"] = refusal
    answers["-V"] = (0, "", "OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024\n")
    scr = run("1", "5", ENTER, ESC, ESC, ESC, "q")
    panel = next(f for f in flat(scr) if "General knowledge — sshd_config(5)" in f)
    assert ("Default of this version: not measured: sshd refuses -T here: “Missing privilege separation "
            "directory: /run/sshd”") in panel
    assert "Recorded on 5 December 2026 for the same version (Ubuntu 24.04, Linux Mint 22.3): without-password" in panel
    assert "Applied: not measured: sshd refuses -T here" in panel


def test_an_old_value_name_sshd_prints_is_said_as_such(tools):
    # Measured on the workstation (OpenSSH 9.6, 5 December 2026): sshd -T
    # prints without-password, a value the panel's list does not name.
    answers, _calls = tools
    answers["-T -f /dev/null"] = (0, "permitrootlogin without-password\n", "")
    answers["-T -f"] = (0, "permitrootlogin without-password\n", "")
    scr = run("1", "5", ENTER, ESC, ESC, ESC, "q")
    panel = next(f for f in flat(scr) if "General knowledge — sshd_config(5)" in f)
    assert ("Default of this version: without-password (former name of prohibit-password) "
            "(sshd -T -f /dev/null)") in panel
    assert "Applied: without-password (former name of prohibit-password) (sshd -T)" in panel


def test_a_directive_bob_found_shows_its_finding_and_its_cis_reference(monkeypatch):
    from bob.scoring import FindingLevel

    class Hit:
        key, level, message = "ssh.permit_root_login", FindingLevel.ALERT, "root may log in with a password"
    monkeypatch.setattr(C, "findings", lambda tool, t: [Hit()])
    monkeypatch.setattr("bob.cis_refs.host_benchmark", lambda: "CIS Debian 12")
    scr = run("1", "5", ENTER, PGDN, PGDN, ESC, ESC, ESC, "q")
    shown = panel(scr)
    assert "[alert] root may log in with a password" in shown and "bob -e ssh.permit_root_login" in shown
    assert "CIS (ssh.permit_root_login): CIS Debian 12 — " in shown      # the host's benchmark


def test_h_on_the_index_and_on_a_panel():
    scr = run("1", "5", "h", ESC, ENTER, "h", ESC, ESC, ESC, ESC, "q")
    frames = flat(scr)
    assert any("help — Directives" in f and "server (sshd_config) then client" in f for f in frames)
    assert any("help — A directive" in f and "General knowledge" in f for f in frames)


def test_the_menu_s_help_names_entry_5_and_the_file_s_help_names_i():
    scr = run("1", "h", ESC, "1", ENTER, "h", ESC, ESC, ESC, ESC, "q")
    frames = flat(scr)
    assert any("help — SSH" in f and "5 Directives" in f for f in frames)
    assert any("i (a file of sshd or ssh)" in f for f in frames)


def test_the_allowed_keys_help_says_two_confirmations():
    # 0.47.0 asked the second confirmation always; its help still said
    # "in a session that came in over SSH" (fixed in 0.48.0).
    from bob import i18n
    for lang in ("en", "fr"):
        i18n.init(lang)
        for topic in ("ssh_allowed", "ssh_allowed_line"):
            body = i18n.t(f"screen_help.{topic}.body")
            assert ("two confirmations" in body) or ("deux confirmations" in body), (lang, topic)
            assert "over SSH)" not in body and "arrivée par SSH)" not in body
    i18n.init("en")


def test_the_index_never_asks_one_key_more():
    from bob.tui import config as screen
    with pytest.raises(_KeysRanOut):
        screen.run(_Screen(keys("1", "5", ENTER)), None, t)
