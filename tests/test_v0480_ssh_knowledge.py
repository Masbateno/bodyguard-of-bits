"""v0.48.0 (B-070) — the knowledge base of the sshd and ssh directives: the
lines read in the order the program reads them, what each one does, what is
measured (every command faked: tests never run the host's sshd), and the data
file kept in step with the locales."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from bob import ssh_knowledge as K
from bob.config_files import File

LOCALES = Path(K.__file__).parent / "locales"


def reading(side: str, files: "dict[str, str | None]", roots=None, includes=None) -> K.Reading:
    """A reading of in-memory files; Include patterns are file names."""
    roots = roots or [next(iter(files))]
    return K.read_order(side, roots, lambda p: files.get(p),
                        includes or (lambda parent, pattern: [p for p in files if p.endswith("/" + pattern)]))


def states(said) -> "list[tuple[int, str, str]]":
    return [(s.line.number, s.line.path.rsplit("/", 1)[-1], s.state) for s in said]


def judge(side, name, read):
    d = K.lookup(side, name)
    return K.verdicts(side, d.names() if d else (name.lower(),), d.many if d else "unknown", read)


# -- lines ------------------------------------------------------------------

@pytest.mark.parametrize("raw, expected", [
    ("PermitRootLogin no", ("PermitRootLogin", "no")),
    ("PermitRootLogin=no", ("PermitRootLogin", "no")),
    ("  PermitRootLogin = no  ", ("PermitRootLogin", "no")),
    ("PermitRootLogin no # TODO", ("PermitRootLogin", "no")),
    ('Banner "/etc/a#b"', ("Banner", '"/etc/a#b"')),
    ("Match all", ("Match", "all")),
    ("Match", ("Match", "")),
    ("# PermitRootLogin yes", None),
    ("", None),
    ("   ", None),
])
def test_a_line_is_read_as_the_manual_pages_say(raw, expected):
    assert K.parse_line(raw) == expected


def test_an_included_file_s_lines_come_at_the_place_of_its_include():
    files = {"/e/main": "PermitRootLogin no\nInclude a.conf\nPasswordAuthentication yes\n",
             "/e/a.conf": "PermitRootLogin yes\n"}
    read = reading("sshd", files)
    assert [(ln.path, ln.number) for ln in read.lines] == [
        ("/e/main", 1), ("/e/main", 2), ("/e/a.conf", 1), ("/e/main", 3)]
    assert read.roots == ["/e/main"]


def test_a_match_opened_in_an_included_file_ends_with_that_file():
    # Measured with sshd -T and ssh -G, 5 December 2026: what follows the
    # Include is global again.
    files = {"/e/main": "Include a.conf\nX11Forwarding no\n", "/e/a.conf": "Match User ann\nX11Forwarding yes\n"}
    read = reading("sshd", files)
    by = {(ln.path, ln.number): ln.block for ln in read.lines}
    assert by[("/e/a.conf", 2)] == "Match User ann" and by[("/e/main", 2)] == ""
    files = {"/e/main": "Include a.conf\nUser frommain\n", "/e/a.conf": "Host foo\nUser fromfoo\n"}
    by = {(ln.path, ln.number): ln.block for ln in reading("ssh", files).lines}
    assert by[("/e/a.conf", 2)] == "Host foo" and by[("/e/main", 2)] == ""


def test_an_include_inside_a_block_belongs_to_that_block():
    files = {"/e/main": "Match User ann\nInclude a.conf\nX11Forwarding no\n",
             "/e/a.conf": "PermitTTY no\nMatch Address 192.0.2.0/24\nX11Forwarding yes\n"}
    by = {(ln.path, ln.number): ln.block for ln in reading("sshd", files).lines}
    assert by[("/e/a.conf", 1)] == "Match User ann"
    assert by[("/e/a.conf", 3)] == "Match User ann + Match Address 192.0.2.0/24"
    assert by[("/e/main", 3)] == "Match User ann"


def test_host_opens_a_section_for_ssh_only():
    files = {"/e/main": "Host web\nUser ann\n"}
    assert [ln.block for ln in reading("sshd", files).lines] == ["", ""]
    assert [ln.block for ln in reading("ssh", files).lines] == ["Host web", "Host web"]


def test_a_file_bob_could_not_read_is_listed_never_guessed():
    files = {"/e/main": "Include a.conf\n", "/e/a.conf": None}
    read = reading("sshd", files)
    assert read.unread == ["/e/a.conf"]


def test_an_include_loop_stops():
    files = {"/e/main": "Include main\nPort 22\n"}
    read = reading("sshd", files)
    assert len(read.lines) < 40


# -- what each line does -----------------------------------------------------

def test_the_first_value_read_wins_a_later_one_has_no_effect():
    files = {"/e/main": "Include a.conf\nPermitRootLogin no\n", "/e/a.conf": "PermitRootLogin yes\n"}
    said = judge("sshd", "PermitRootLogin", reading("sshd", files))
    assert states(said) == [(1, "a.conf", "wins"), (2, "main", "overridden")]
    assert said[1].by.path == "/e/a.conf" and said[1].by.number == 1
    assert K.winner(said) == ["yes"]


def test_match_all_beats_the_global_value_before_it_or_after_it():
    files = {"/e/main": "PermitRootLogin no\nMatch all\nPermitRootLogin yes\n"}
    said = judge("sshd", "PermitRootLogin", reading("sshd", files))
    assert states(said) == [(1, "main", "overridden"), (3, "main", "match_all")]
    assert K.winner(said) == ["yes"]
    files = {"/e/main": "Include a.conf\nPermitRootLogin no\n", "/e/a.conf": "Match all\nPermitRootLogin yes\n"}
    said = judge("sshd", "PermitRootLogin", reading("sshd", files))
    assert states(said) == [(2, "a.conf", "match_all"), (2, "main", "overridden")]


def test_a_block_after_match_all_never_applies_one_before_it_does():
    files = {"/e/main": ("Match User ann\nX11Forwarding yes\nMatch all\nX11Forwarding no\n"
                         "Match Address 192.0.2.1\nX11Forwarding yes\n")}
    said = judge("sshd", "X11Forwarding", reading("sshd", files))
    assert states(said) == [(2, "main", "in_block"), (4, "main", "match_all"), (6, "main", "overridden")]


def test_inside_a_block_the_block_s_first_value_wins():
    files = {"/e/main": "Match User ann\nX11Forwarding yes\nX11Forwarding no\n"}
    said = judge("sshd", "X11Forwarding", reading("sshd", files))
    assert states(said) == [(2, "main", "in_block"), (3, "main", "overridden")]
    assert said[0].line.block == "Match User ann"
    assert K.winner(said) is None


def test_lines_of_a_directive_that_adds_up_each_add():
    files = {"/e/main": "AllowUsers ann\nAllowUsers bob\nPort 22\nPort 2222\n"}
    read = reading("sshd", files)
    assert states(judge("sshd", "AllowUsers", read)) == [(1, "main", "adds"), (2, "main", "adds")]
    assert K.winner(judge("sshd", "Port", read)) == ["22", "2222"]


def test_a_former_name_counts_for_its_directive():
    files = {"/e/main": "ChallengeResponseAuthentication no\nKbdInteractiveAuthentication yes\n"}
    said = judge("sshd", "KbdInteractiveAuthentication", reading("sshd", files))
    assert states(said) == [(1, "main", "wins"), (2, "main", "overridden")]


def test_a_directive_not_in_the_base_is_listed_without_a_verdict():
    # SendEnv adds up; BOB does not know that yet: no "wins", no "no effect".
    files = {"/e/main": "SendEnv LANG\nSendEnv LC_*\n"}
    assert states(judge("ssh", "SendEnv", reading("ssh", files))) == [(1, "main", "listed"), (2, "main", "listed")]


def test_a_panel_of_a_directive_not_in_the_base_judges_no_line(fake):
    files = {"/e/main": "SendEnv LANG\nSendEnv LC_*\n"}
    f = K.facts("ssh", "SendEnv", reading("ssh", files))
    assert f.directive is None and [s.state for s in f.said] == ["listed", "listed"]


def test_ssh_the_first_section_covering_every_destination_wins():
    files = {"/u/config": "Host web\nUser ann\nHost *\nUser bob\nHost db\nUser cat\n",
             "/e/ssh_config": "User dan\n"}
    read = reading("ssh", files, roots=["/u/config", "/e/ssh_config"])
    said = judge("ssh", "User", read)
    assert states(said) == [(2, "config", "in_block"), (4, "config", "wins"), (6, "config", "overridden"),
                            (1, "ssh_config", "overridden")]


def test_ssh_the_account_s_file_is_read_before_the_system_s():
    files = {"/u/config": "ForwardAgent no\n", "/e/ssh_config": "ForwardAgent yes\n"}
    read = reading("ssh", files, roots=["/u/config", "/e/ssh_config"])
    assert states(judge("ssh", "ForwardAgent", read)) == [(1, "config", "wins"), (1, "ssh_config", "overridden")]


def test_identity_files_add_up():
    files = {"/u/config": "IdentityFile ~/.ssh/a\nHost x\nIdentityFile ~/.ssh/b\n"}
    assert [s.state for s in judge("ssh", "IdentityFile", reading("ssh", files))] == ["adds", "adds"]


def test_block_and_include_lines_are_structure():
    files = {"/e/main": "Match all\nX11Forwarding no\n"}
    assert [s.state for s in judge("sshd", "Match", reading("sshd", files))] == ["structure"]


# -- values -----------------------------------------------------------------

def test_two_spellings_of_one_value_are_the_same():
    prl = K.lookup("sshd", "PermitRootLogin")
    assert K.same(prl, "without-password", "prohibit-password") is True
    assert K.same(prl, "yes", "no") is False
    assert K.same(K.lookup("sshd", "LoginGraceTime"), "2m", "120") is True
    assert K.same(K.lookup("sshd", "Ciphers"), "aes128-ctr", "aes256-ctr") is None
    assert K.same(None, "a", "a") is None


@pytest.mark.parametrize("value, expected", [("90", 90), ("2m", 120), ("1m30s", 90), ("1h", 3600),
                                             ("x", None), ("", None), ("1q", None)])
def test_a_time_as_sshd_config_reads_it(value, expected):
    assert K.seconds(value) == expected


def test_keywords_are_lowercased_openssh_10_6_prints_them_in_mixed_case():
    # Measured on Kali Rolling (OpenSSH 10.6p2), 5 December 2026.
    got = K._dump("AddressFamily any\nPort 22\nport 2222\n")
    assert got == {"addressfamily": ["any"], "port": ["22", "2222"]}


# -- measured (every command faked) -----------------------------------------

@pytest.fixture
def fake(monkeypatch):
    """Every command BOB runs, answered from *answers*: argv[0..1] → reply."""
    calls: "list[list[str]]" = []
    answers: "dict[str, tuple]" = {}

    def run(argv):
        calls.append(list(argv))
        if argv[0] == "ssh-keygen":
            path = argv[argv.index("-f") + 1]
            calls[-1].append(oct(os.stat(os.path.dirname(path)).st_mode & 0o777))
            Path(path).write_text("key")
            return answers.get("ssh-keygen", (0, "", ""))
        for key, reply in answers.items():
            if " ".join(argv).startswith(key) or key in argv:
                return reply(argv) if callable(reply) else reply
        return (0, "", "")
    monkeypatch.setattr(K, "_run", run)
    monkeypatch.setattr(K, "_binary", lambda side: "/usr/sbin/sshd" if side == "sshd" else "/usr/bin/ssh")
    return calls, answers


def test_the_default_is_sshd_t_on_an_empty_file_with_a_throwaway_host_key(fake):
    calls, answers = fake
    answers["-T"] = (0, "permitrootlogin without-password\nport 22\n", "")
    m = K.defaults("sshd")
    assert m.ok and m.values["permitrootlogin"] == ["without-password"]
    keygen, dump = calls
    assert keygen[-1] == "0o700"                          # a private directory
    key = keygen[keygen.index("-f") + 1]
    assert dump[:4] == ["/usr/sbin/sshd", "-T", "-f", os.devnull] and dump[4:] == ["-h", key]
    assert not os.path.exists(os.path.dirname(key))        # removed afterwards


def test_sshd_refusing_without_its_directory_is_said_in_its_own_words(fake):
    _calls, answers = fake
    answers["-T"] = (255, "", "Missing privilege separation directory: /run/sshd\n")
    m = K.defaults("sshd")
    assert not m.ok and m.reason == "privsep" and m.said == "Missing privilege separation directory: /run/sshd"
    answers["-T"] = (255, "", "something else\nlast words\n")
    assert K.defaults("sshd").reason == "failed" and K.defaults("sshd").said == "last words"


def test_no_throwaway_key_no_sshd_t(fake):
    calls, answers = fake
    answers["ssh-keygen"] = (1, "", "")
    assert K.defaults("sshd").reason == "no_keygen"
    assert not any("-T" in c for c in calls)


def test_the_client_default_is_ssh_g_without_any_file(fake):
    calls, answers = fake
    answers["-G"] = (0, "forwardagent no\n", "")
    assert K.defaults("ssh").values == {"forwardagent": ["no"]}
    assert calls == [["/usr/bin/ssh", "-G", "-F", os.devnull, "kb.invalid"]]


def test_applied_reads_the_main_file(fake):
    calls, answers = fake
    answers["-T"] = (0, "permitrootlogin no\n", "")
    assert K.applied("/e/sshd_config").values["permitrootlogin"] == ["no"]
    assert calls[-1][1:4] == ["-T", "-f", "/e/sshd_config"]


def _said_about(conf_marker):
    def reply(argv):
        conf = argv[argv.index("-f") + 1] if "-f" in argv else argv[argv.index("-F") + 1]
        return conf_marker(conf)
    return reply


@pytest.mark.parametrize("stderr, code, state", [
    ("{c}: line 1: Bad configuration option: FooBar\n{c}: terminating, 1 bad configuration options\n", 255, "unknown"),
    ("{c} line 1: Deprecated option UsePrivilegeSeparation\n", 0, "deprecated"),
    ('{c} line 1: unsupported option "maybe".\n', 255, "refused"),
    ("", 0, "accepted"),
])
def test_one_line_alone_as_sshd_t_says_it(fake, stderr, code, state):
    _calls, answers = fake
    answers["-t"] = _said_about(lambda c: (code, "", stderr.format(c=c)))
    got = K.check_line("sshd", "PermitRootLogin maybe")
    assert got.state == state
    assert all("line.conf" not in m and not m.startswith("terminating") for m in got.messages)
    if state == "unknown":
        assert got.messages == ["line 1: Bad configuration option: FooBar"]


def test_ssh_g_s_other_words_are_not_the_line_s_verdict(fake):
    _calls, answers = fake
    answers["-G"] = _said_about(lambda c: (0, "", "Pseudo-terminal will not be allocated because stdin is not a terminal.\n"))
    assert K.check_line("ssh", "ForwardAgent no") == K.Check("accepted", [])


@pytest.mark.parametrize("line", ["Match exec /tmp/x", "Host *", "Include /etc/x", "match all", "# c", ""])
def test_a_block_or_an_include_is_never_checked_alone(fake, line):
    # Match exec would run a command; an Include reads other files.
    calls, _answers = fake
    assert K.check_line("ssh", line).state == "not_run"
    assert K.check_line("sshd", line).state == "not_run"
    assert calls == []


def test_the_line_s_file_is_written_in_a_private_directory_then_removed(fake):
    calls, answers = fake
    seen = {}

    def reply(argv):
        conf = argv[argv.index("-f") + 1]
        seen["mode"] = oct(os.stat(os.path.dirname(conf)).st_mode & 0o777)
        seen["text"] = Path(conf).read_text()
        seen["conf"] = conf
        return (0, "", "")
    answers["-t"] = reply
    K.check_line("sshd", "  PermitRootLogin no  ")
    assert seen["mode"] == "0o700" and seen["text"] == "PermitRootLogin no\n"
    assert not os.path.exists(seen["conf"])


# -- one panel's facts --------------------------------------------------------

def test_the_host_key_sshd_t_prints_is_bob_s_own_never_shown(fake):
    calls, answers = fake
    answers["-T"] = (0, "hostkey /tmp/bob-kb-x/host_key\n", "")
    f = K.facts("sshd", "HostKey", reading("sshd", {"/e/main": "HostKey /etc/ssh/k\n"}))
    assert f.default.reason == "throwaway" and f.applied.reason == "throwaway"
    assert not any("-T" in c for c in calls)


def test_a_default_not_measured_falls_back_on_the_same_version_s_record(fake):
    _calls, answers = fake
    answers["-T"] = (255, "", "Missing privilege separation directory: /run/sshd\n")
    answers["/usr/bin/ssh -V"] = (0, "", "OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024\n")
    answers["/usr/sbin/sshd -V"] = (0, "", "OpenSSH_9.6p1 Ubuntu-3ubuntu13.20, OpenSSL 3.0.13 30 Jan 2024\n")
    f = K.facts("sshd", "PermitRootLogin", reading("sshd", {"/e/main": ""}))
    assert f.version == "OpenSSH_9.6p1 Ubuntu-3ubuntu13.20"
    assert f.default_recorded == ("without-password", ["Ubuntu 24.04", "Linux Mint 22.3"])


def test_records_that_disagree_are_no_fallback():
    # OpenSSH_10.0p2: Fedora 43 and Leap print "usepam no", Alpine 3.22 nothing.
    assert K.recorded_for("sshd", "usepam", "OpenSSH_10.0p2") == (None, [])
    assert K.recorded_for("sshd", "permitrootlogin", "OpenSSH_0.0") == (None, [])


def test_a_default_that_varies_is_told_two_spellings_are_not():
    assert K.varies(K.lookup("sshd", "PermitRootLogin")) == []
    got = dict(K.varies(K.lookup("ssh", "ForwardX11Trusted")))
    assert "Debian 13" in got["yes"] and "Fedora 44" in got["no"]


def test_the_line_opened_on_is_found_among_the_lines_read(fake):
    files = {"/e/main": "PermitRootLogin no\nPermitRootLogin yes\n"}
    read = reading("sshd", files)
    line = K.Line("/e/main", 2, "PermitRootLogin yes", "PermitRootLogin", "yes")
    f = K.facts("sshd", "PermitRootLogin", read, line)
    assert f.line_said.state == "overridden" and f.check is not None
    elsewhere = K.Line("/e/other", 1, "PermitRootLogin yes", "PermitRootLogin", "yes")
    assert K.facts("sshd", "PermitRootLogin", read, elsewhere).line_said is None


# -- the files, as --manage-config lists them ---------------------------------

def test_the_reading_follows_the_listed_files_the_account_s_file_first(tmp_path):
    texts = {"/etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n",
             "/etc/ssh/sshd_config.d/a.conf": "Port 2222\n",
             "/etc/ssh/ssh_config": "Include ssh_config.d/*.conf\n",
             "/etc/ssh/ssh_config.d/b.conf": "User x\n",
             str(tmp_path / ".ssh/config"): "Include extra\nUser y\n",
             str(tmp_path / ".ssh/extra"): "User z\n"}
    files = [File("ssh", Path("/etc/ssh/sshd_config"), "main", "sshd", "readable"),
             File("ssh", Path("/etc/ssh/sshd_config.d/a.conf"), "include", "sshd", "readable", via="/etc/ssh/sshd_config"),
             File("ssh", Path("/etc/ssh/ssh_config"), "client", "ssh", "readable"),
             File("ssh", Path("/etc/ssh/ssh_config.d/b.conf"), "client_include", "ssh", "readable", via="/etc/ssh/ssh_config"),
             File("ssh", tmp_path / ".ssh/config", "own", "ssh", "readable", own=True),
             File("ssh", tmp_path / ".ssh/extra", "own_include", "ssh", "readable", own=True,
                  via=str(tmp_path / ".ssh/config")),
             File("ssh", tmp_path / ".ssh/authorized_keys", "own_keys", "keys", "readable", own=True)]
    text_of = lambda f: texts[str(f.path)]                 # noqa: E731
    server = K.reading("sshd", files, text_of)
    assert [(Path(ln.path).name, ln.value) for ln in server.lines if ln.keyword == "Port"] == [
        ("a.conf", "2222"), ("sshd_config", "22")]
    client = K.reading("ssh", files, text_of)
    assert [(Path(ln.path).name, ln.value) for ln in client.lines if ln.keyword == "User"] == [
        ("extra", "z"), ("config", "y"), ("b.conf", "x")]
    assert client.roots == [str(tmp_path / ".ssh/config"), "/etc/ssh/ssh_config"]


def test_a_listed_file_not_readable_is_unread():
    files = [File("ssh", Path("/etc/ssh/sshd_config"), "main", "sshd", "unreadable")]
    read = K.reading("sshd", files, lambda f: pytest.fail("never read"))
    assert read.unread == ["/etc/ssh/sshd_config"]


def test_an_absent_file_has_no_line_and_is_not_unread():
    # Measured on the workstation (5 December 2026): an account without
    # ~/.ssh/config had it said "not read" in ssh's panels — an absence
    # is a measure, not a refusal.
    files = [File("ssh", Path("/h/.ssh/config"), "own", "ssh", "absent", own=True),
             File("ssh", Path("/etc/ssh/ssh_config"), "client", "ssh", "unreadable")]
    read = K.reading("ssh", files, lambda f: pytest.fail("never read"))
    assert read.unread == ["/etc/ssh/ssh_config"] and read.lines == []


# -- the data, kept in step with the locales ----------------------------------

def _locale(lang):
    return json.loads((LOCALES / f"{lang}.json").read_text(encoding="utf-8"))


def test_the_base_holds_46_server_and_25_client_directives_each_one_once():
    # 41 and 21 in v0.48.0; five and four more in v0.53.0 (B-081).
    for side, count in (("sshd", 46), ("ssh", 25)):
        names = [d.key for d in K.directives(side)]
        assert len(names) == count and len(set(names)) == count


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_every_directive_has_its_three_texts_and_no_text_is_orphaned(lang):
    kb = _locale(lang)["ssh_kb"]
    for side in K.SIDES:
        assert set(kb[side]) == {d.key for d in K.directives(side)}
        for d in K.directives(side):
            assert set(kb[side][d.key]) == {"what", "why", "danger"}
            assert all(v.strip() for v in kb[side][d.key].values())


def test_each_directive_s_findings_exist_and_its_kind_is_known():
    from bob.explain import EXPLAIN_KEYS
    for side in K.SIDES:
        for d in K.directives(side):
            assert d.kind in ("yesno", "choice", "number", "time", "list", "patterns", "text")
            assert d.many in ("first", "append", "block")
            assert set(d.findings) <= set(EXPLAIN_KEYS), d.name
            if d.kind in ("yesno", "choice"):
                assert d.values, d.name


def test_every_record_holds_each_directive_but_blocks_and_per_account_ones():
    data = json.loads(K.DATA_FILE.read_text(encoding="utf-8"))
    for rec in data["recorded"]:
        for side in K.SIDES:
            expected = {d.key for d in K.directives(side) if d.many != "block"}
            if side == "ssh":
                expected -= {"hostname", "user", "userknownhostsfile"}
            assert set(rec[side]) == expected, rec["where"]
