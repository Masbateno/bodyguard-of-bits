"""v0.50.0 (B-078) — what apt applies, read in its files and asked of apt
itself (bob/apt_knowledge.py).

The real apt runs here on a tree of the test's own, named through
APT_CONFIG (its configuration folder, its sources, its preferences, its
lists): the host's files are never read. Without apt the real-apt tests are
skipped; the rest builds apt's answers by hand.
"""

from __future__ import annotations

import os
import shutil

import pytest

from bob import apt_knowledge as K
from bob import config_files as C

APT = shutil.which("apt-config") and shutil.which("apt-get") and shutil.which("apt-cache")
needs_apt = pytest.mark.skipif(not APT, reason="apt")


@pytest.fixture
def tree(monkeypatch, tmp_path):
    """An apt tree of the test's own: BOB lists it (config_files' paths), apt
    reads it (APT_CONFIG). Returns its root."""
    apt = tmp_path / "apt"
    for d in ("apt.conf.d", "sources.list.d", "preferences.d", "lists/partial"):
        (apt / d).mkdir(parents=True)
    for name, value in (("_APT_LIST", "sources.list"), ("_APT_PARTS", "sources.list.d"), ("_APT_PREFS", "preferences"),
                        ("_APT_PREFS_D", "preferences.d"), ("_APT_CONF", "apt.conf"), ("_APT_CONF_D", "apt.conf.d")):
        monkeypatch.setattr(C, name, apt / value)
    real_which = shutil.which
    monkeypatch.setattr(C.shutil, "which", lambda name: real_which(name) or f"/usr/bin/{name}")
    env = tmp_path / "env.conf"
    env.write_text(f'Dir::Etc::parts "{apt}/apt.conf.d";\nDir::Etc::main "{apt}/apt.conf";\n'
                   f'Dir::Etc::SourceList "{apt}/sources.list";\nDir::Etc::SourceParts "{apt}/sources.list.d";\n'
                   f'Dir::Etc::Preferences "{apt}/preferences";\nDir::Etc::PreferencesParts "{apt}/preferences.d";\n'
                   f'Dir::State::Lists "{apt}/lists";\nDir::State::status "{apt}/status";\n'
                   f'Dir::Cache "{tmp_path}/cache";\n')
    (apt / "status").write_text("")
    monkeypatch.setenv("APT_CONFIG", str(env))
    return apt


def s(name):
    return K.lookup(name)


# --------------------------------------------------------------------------
# apt.conf read as apt reads it (measured with apt 2.8.4)
# --------------------------------------------------------------------------

@pytest.mark.parametrize("name, read", [
    ("20auto-upgrades", True), ("99bob", True), ("a.conf", True), ("c_d", True), ("x-1.y.conf", True),
    ("b.txt", False), ("e.list", False), ("k.pref", False), ("g.bak", False), ("h~", False),
    ("l.dpkg-dist", False), ("f.disabled", False), ("with space", False),
])
def test_the_names_apt_reads_in_its_folder(name, read):
    assert K.apt_reads(name) is read


def test_the_files_in_apt_s_order_the_main_file_last(tree):
    for name in ("50z", "10a", "b.txt", "99bob"):
        (tree / "apt.conf.d" / name).write_text("")
    (tree / "apt.conf").write_text("")
    assert [p.name for p in K.conf_files()] == ["10a", "50z", "99bob", "apt.conf"]


def test_statements_scopes_lists_and_comments():
    text = ('// c\nBob::Unq yes;\nbob::case "lower"; BOB::CASE "upper";\n'
            'Bob { Nest { Deep "1"; }; List { "x"; "y"; }; };\nBob::L2:: "a";\n# hash\n'
            '/* block\n   comment */ Bob::After "z";\nBob::Url "http://h/x#frag"; // tail\n#clear Bob::L2;\n')
    got = [(ln.number, ln.low, ln.value, ln.op, ln.alone) for ln in K.parse_conf("f", text)]
    assert got == [(2, "bob::unq", "yes", "set", True), (3, "bob::case", "lower", "set", False),
                   (3, "bob::case", "upper", "set", False), (4, "bob::nest::deep", "1", "set", False),
                   (4, "bob::list", "x", "append", False), (4, "bob::list", "y", "append", False),
                   (5, "bob::l2", "a", "append", True), (8, "bob::after", "z", "set", True),
                   (9, "bob::url", "http://h/x#frag", "set", True), (10, "bob::l2", None, "clear", False)]


def test_a_value_set_in_a_block_and_on_a_line_the_last_wins():
    lines = K.parse_conf("f", 'APT { Periodic { Unattended-Upgrade "1"; }; };\nAPT::Periodic::Unattended-Upgrade "0";\n')
    evs = K.events(s("APT::Periodic::Unattended-Upgrade"), lines)
    assert [e.number for e in evs] == [1, 2] and K.read_value(s("APT::Periodic::Unattended-Upgrade"), evs) == "0"


def test_a_clear_empties_a_list_read_before_it():
    lines = K.parse_conf("f", 'DPkg::Post-Invoke:: "a";\n#clear DPkg::Post-Invoke;\nDPkg::Post-Invoke:: "b";\n')
    assert K.read_value(s("DPkg::Post-Invoke"), K.events(s("DPkg::Post-Invoke"), lines)) == ["b"]


def test_apt_s_dump_read():
    values, lists = K.parse_dump('APT "";\nAPT::Install-Recommends "1";\nDPkg::Post-Invoke "";\n'
                                 'DPkg::Post-Invoke:: "x y";\nDPkg::Post-Invoke:: "z";\n')
    assert values["apt::install-recommends"] == "1" and lists["dpkg::post-invoke"] == ["x y", "z"]


def _measure(**values):
    return K.Measure(True, values={k.lower(): v for k, v in values.items()})


def test_a_value_no_file_gives_is_apt_s_own_never_a_disagreement(tree):
    f = K.facts(s("APT::Install-Recommends"), _measure(**{"APT::Install-Recommends": "1"}))
    assert f.agree and not f.lines and f.applied == "1"


def test_bob_s_reading_against_apt_s_answer(tree):
    (tree / "apt.conf.d" / "10a").write_text('APT::Install-Recommends "false";\n')
    assert K.facts(s("APT::Install-Recommends"), _measure(**{"APT::Install-Recommends": "0"})).agree
    f = K.facts(s("APT::Install-Recommends"), _measure(**{"APT::Install-Recommends": "1"}))
    assert not f.agree and f.read == "false" and f.applied == "1"


def test_a_file_apt_could_not_read_is_said(tree):
    m = K.Measure(True, unread=["/etc/apt/apt.conf.d/90proxy"])
    assert "/etc/apt/apt.conf.d/90proxy" in K.facts(s("Acquire::http::Proxy"), m).unread


def test_a_line_read_after_a_file_is_found(tree):
    (tree / "apt.conf.d" / "99bob").write_text('APT::Install-Recommends "false";\n')
    (tree / "apt.conf.d" / "99zz").write_text('APT::Install-Recommends "true";\n')
    (tree / "apt.conf").write_text('APT::Install-Suggests "true";\n')
    lines, _u = K.file_lines(K._read_text)
    later = K.later_than(str(tree / "apt.conf.d" / "99bob"), s("APT::Install-Recommends"), lines)
    assert [(os.path.basename(ln.path), ln.number) for ln in later] == [("99zz", 1)]


@needs_apt
def test_bob_reads_what_apt_reads_on_a_tree_of_its_own(tree):
    (tree / "apt.conf.d" / "20auto-upgrades").write_text(
        'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n')
    (tree / "apt.conf.d" / "50x").write_text(
        '/* a comment */\nUnattended-Upgrade { Automatic-Reboot "true"; Mail root; };\n'
        'DPkg::Post-Invoke { "echo a"; };\n')
    (tree / "apt.conf.d" / "60y.txt").write_text('APT::Periodic::Unattended-Upgrade "7";\n')     # skipped by apt
    (tree / "apt.conf").write_text('APT::Periodic::Update-Package-Lists "2";\n#clear DPkg::Post-Invoke;\n')
    m = K.measure()
    assert m.ok, m.said
    for name, value in (("APT::Periodic::Update-Package-Lists", "2"), ("APT::Periodic::Unattended-Upgrade", "1"),
                        ("Unattended-Upgrade::Automatic-Reboot", "true"), ("Unattended-Upgrade::Mail", "root")):
        f = K.facts(s(name), m)
        assert f.agree and f.applied == value, (name, f.read, f.applied)
    assert K.facts(s("DPkg::Post-Invoke"), m).applied is None


@needs_apt
def test_a_file_your_account_cannot_read_is_said_unread(tree):
    if os.geteuid() == 0:
        pytest.skip("root reads every file")
    secret = tree / "apt.conf.d" / "90proxy"
    secret.write_text('Acquire::http::Proxy "http://u:p@proxy.invalid:3128";\n')
    secret.chmod(0)
    try:
        m = K.measure()
    finally:
        secret.chmod(0o600)
    assert m.ok and str(secret) in m.unread and "acquire::http::proxy" not in m.values


@needs_apt
def test_a_syntax_error_stops_apt(tree):
    (tree / "apt.conf.d" / "50bad").write_text('Bob::X "broken\n')
    m = K.measure()
    assert not m.ok and m.reason == "failed" and any("50bad" in w for w in m.said)
    assert K.check("conf").state == "failed"


# --------------------------------------------------------------------------
# The sources
# --------------------------------------------------------------------------

def test_one_line_entries_switched_off_ones_too():
    ents = K.parse_list("f.list", "deb http://example.invalid/a stable main contrib # mine\n"
                                  "# deb [ trusted=yes arch=amd64 ] http://example.invalid/b stable main\n"
                                  "# a comment\ndeb-src http://example.invalid/a stable main\n")
    assert [(e.index, e.enabled, e.types, e.components) for e in ents] == [
        (1, True, ("deb",), ("main", "contrib")), (2, False, ("deb",), ("main",)), (4, True, ("deb-src",), ("main",))]
    assert ents[1].option("trusted") == "yes" and ents[1].unsafe() == ["trusted"]


def test_deb822_stanzas_numbered_as_apt_numbers_them():
    text = ("# head\nTypes: deb\nURIs: http://example.invalid/e\nSuites: stable\nComponents: main\nTrusted: yes\n\n"
            "Types: deb deb-src\nURIs: http://example.invalid/g\nSuites: stable testing\nComponents: main\n"
            "Enabled: no\nSigned-By: /k.gpg\n")
    ents = K.parse_deb822("x.sources", text)
    assert [(e.index, e.number, e.end, e.enabled) for e in ents] == [(1, 2, 6, True), (2, 8, 13, False)]
    assert ents[0].unsafe() == ["trusted"] and ents[1].option("signed-by") == "/k.gpg"
    assert ents[1].suites == ("stable", "testing") and ents[1].id == "x.sources:2"


def test_apt_s_policy_read():
    out = ("Package files:\n 100 /var/lib/dpkg/status\n     release a=now\n"
           " 500 http://example.invalid/debian stable/main amd64 Packages\n"
           "     release v=13,o=Debian,a=stable,n=trixie,l=Debian,c=main,b=amd64\n     origin example.invalid\n"
           " 100 http://example.invalid/debian stable-backports/main amd64 Packages\n"
           "     release o=Debian Backports,a=stable-backports,n=trixie-backports,c=main,b=amd64\n"
           "Pinned packages:\n     snapd -> 2.78 with priority -10\n")
    idx, pinned = K.parse_policy(out)
    assert [(x.priority, x.suite, x.component, x.origin) for x in idx] == [
        (500, "stable", "main", "example.invalid"), (100, "stable-backports", "main", "")]
    assert idx[0].release["o"] == "Debian" and pinned == [("snapd", "2.78", -10)]
    e = K.parse_list("f", "deb http://example.invalid/debian stable main\n")[0]
    assert [x.priority for x in K.priorities(e, idx)] == [500]


@needs_apt
def test_apt_names_the_entries_it_reads(tree):
    (tree / "sources.list").write_text("deb http://example.invalid/a stable main\n"
                                       "# deb http://example.invalid/c stable main\n")
    (tree / "sources.list.d" / "x.sources").write_text(
        "Types: deb\nURIs: http://example.invalid/e\nSuites: stable\nComponents: main\nEnabled: no\n\n"
        "Types: deb\nURIs: http://example.invalid/f\nSuites: stable\nComponents: main\n")
    read, said = K.read_entries()
    assert read == {f"{tree}/sources.list:1", f"{tree}/sources.list.d/x.sources:2"}, said
    ents, unread = K.entries()
    assert not unread and [(e.id in read) for e in ents] == [True, False, False, True]


# --------------------------------------------------------------------------
# The pins
# --------------------------------------------------------------------------

def _index(prio, **release):
    return K.Index(prio, "http://example.invalid/d", f"{release.get('a', 'stable')}/main", "amd64", release,
                   release.pop("origin", "example.invalid"))


def test_a_pin_selects_the_indexes_apt_would():
    idx = [_index(700, o="linuxmint", c="upstream", a="zena"), _index(500, o="Ubuntu", c="main", a="noble")]
    pol = K.Policy(True, indexes=idx)
    p = K.Pin("p", 1, 3, "*", "release o=linuxmint,c=upstream", "700")
    selected, versions, evaluated = K.pin_effect(p, pol)
    assert evaluated and [x.priority for x in selected] == [700] and versions == []
    assert K.pin_matches(K.Pin("p", 1, 3, "*", 'origin "example.invalid"', "1"), idx[1]) is True
    assert K.pin_matches(K.Pin("p", 1, 3, "*", "release a=nob*", "1"), idx[1]) is True
    assert K.pin_matches(K.Pin("p", 1, 3, "*", "version 1.*", "1"), idx[1]) is None
    assert K.pin_matches(K.Pin("p", 1, 3, "*", "release /^no/", "1"), idx[1]) is None


def test_a_pin_on_named_packages_reads_apt_s_pinned_list():
    pol = K.Policy(True, pinned=[("snapd", "2.78", -10), ("other", "1", 5)])
    p = K.parse_prefs("p", "Package: snapd\nPin: release a=*\nPin-Priority: -10\n")[0]
    assert p.specific and K.pin_effect(p, pol)[1] == [("snapd", "2.78", -10)]
    assert not K.parse_prefs("p", "Package: lib*\nPin: release a=x\nPin-Priority: 1\n")[0].specific


@needs_apt
def test_apt_keeps_the_first_pin_that_matches(tree):
    # Measured on 6 December 2026 (apt 2.8.4): preferences first, then the
    # folder by name; the first pin wins — the reverse of apt.conf.
    (tree / "preferences").write_text("Package: *\nPin: release o=Nobody\nPin-Priority: 111\n")
    (tree / "preferences.d" / "00bob").write_text("Package: *\nPin: release o=Nobody\nPin-Priority: 222\n")
    pol = K.policy()
    assert pol.ok, pol.said
    assert [p.priority for p in K.pins()[0]] == ["111", "222"]


# --------------------------------------------------------------------------
# After a write
# --------------------------------------------------------------------------

def test_only_what_apt_read_before_counts_as_broken():
    ok, failed = K.Start("ok"), K.Start("failed", 100, ["E: Syntax error"])
    assert K.broken({c: ok for c in K.CHECKS}, {"conf": failed, "sources": ok, "prefs": ok}) == ["conf"]
    assert K.broken({"conf": failed, "sources": ok, "prefs": ok}, {"conf": failed, "sources": ok, "prefs": ok}) == []
    assert K.new_words({c: ok for c in K.CHECKS}, {"conf": K.Start("ok", 0, ["W: x"]), "sources": ok,
                                                   "prefs": ok}) == {"conf": ["W: x"]}


def test_the_base_and_its_defaults():
    names = [x.name for x in K.settings()]
    assert len(names) == len(set(names)) == 30
    assert {x.group for x in K.settings()} == set(K.GROUPS)
    assert all(not x.editable for x in K.settings() if x.group == "hooks")
    assert K.lookup("unattended-upgrade::automatic-reboot").default == "false"
    assert K.BOB_CONF_NAME == "99bob" and K.BOB_PREFS_NAME == "00bob"


def test_a_file_not_made_yet_is_placed_by_its_name(tree):
    (tree / "apt.conf.d" / "50x").write_text('APT::Install-Recommends "true";\n')
    (tree / "apt.conf").write_text('APT::Install-Recommends "true";\n')
    lines, _u = K.file_lines(K._read_text)
    later = K.later_than(str(tree / "apt.conf.d" / "99bob"), s("APT::Install-Recommends"), lines)
    assert [os.path.basename(ln.path) for ln in later] == ["apt.conf"]
