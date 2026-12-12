"""v0.50.0 (B-079) — what Samba applies, read in smb.conf and asked of
testparm itself (bob/samba_knowledge.py).

The files are the test's own (tmp_path): the host's smb.conf is never read.
The real testparm runs where it is installed (measured with 4.19.5, 6
December 2026); without it those tests are skipped and the rest builds
testparm's answers by hand.
"""

from __future__ import annotations

import shutil

import pytest

from bob import samba_knowledge as K

TESTPARM = shutil.which("testparm")
needs_testparm = pytest.mark.skipif(not TESTPARM, reason="testparm")


def s(name):
    return K.lookup(name)


# --------------------------------------------------------------------------
# The base
# --------------------------------------------------------------------------

def test_the_base_names_each_parameter_once_and_documents_it():
    names = [n for x in K.settings() for n in x.names]
    assert len(names) == len(set(names))
    assert {x.group for x in K.settings()} == set(K.GROUPS)
    assert "loglevel" not in names          # testparm always shows 1: nothing measured could stand beside it
    assert s("min protocol") == s("server min protocol") and s("writeable").key == "read_only"
    assert s("Server  Min Protocol").key == "server_min_protocol"


def test_a_share_offers_only_the_share_parameters():
    assert all(x.scope == "share" for x in K.for_section("pub"))
    assert len(K.for_section("global")) == len(K.settings())
    assert s("server signing") not in K.for_section("pub")


@pytest.mark.parametrize("name, a, b, same", [
    ("server signing", "mandatory", "required", True), ("server signing", "auto", "if_required", True),
    ("server signing", "disabled", "No", True), ("server smb encrypt", "off", "No", True),
    ("ntlm auth", "yes", "ntlmv1-permitted", True), ("ntlm auth", "no", "ntlmv2-only", True),
    ("ntlm auth", "yes", "ntlmv2-only", False), ("guest ok", "true", "Yes", True), ("guest ok", "1", "No", False),
    ("create mask", "600", "0600", True), ("create mask", "0640", "0600", False),
    ("hosts allow", "192.0.2.  127.0.0.1, ::1", "192.0.2. 127.0.0.1 ::1", True),
    ("map to guest", "bad user", "Bad User", True), ("server min protocol", "smb3", "SMB3", True),
    ("server min protocol", "SMB3_11", "SMB3", True), ("client min protocol", "SMB2_10", "SMB2", True),
    ("server min protocol", "SMB3_00", "SMB3", False),
])
def test_values_compared_as_testparm_prints_them(name, a, b, same):
    assert K.same(s(name), a, b) is same


# --------------------------------------------------------------------------
# smb.conf read as Samba reads it
# --------------------------------------------------------------------------

def test_lines_sections_continuations_and_comments(tmp_path):
    main = tmp_path / "smb.conf"
    main.write_text("# c\n[ Global ]\n   server signing = \\\n   required\n; x\n[My  Share]\n path = /srv\n"
                    "   no equals here\n")
    r = K.read(str(main))
    assert [(ln.section, ln.name, ln.value, ln.number, ln.end) for ln in r.lines] == [
        ("global", "server signing", "required", 3, 4), ("my share", "path", "/srv", 7, 7)]
    assert r.shown == {"global": "Global", "my share": "My Share"} and not r.lines[0].simple
    assert r.where == {"global": f"{main}:2", "my share": f"{main}:6"}


def test_an_include_is_read_in_place_and_an_unreadable_one_named(tmp_path, monkeypatch):
    inc = tmp_path / "inc.conf"
    inc.write_text("server signing = required\n[late]\npath = /l\n")
    main = tmp_path / "smb.conf"
    main.write_text(f"[global]\ninclude = {inc}\nmap to guest = Bad User\ninclude = {tmp_path}/missing.conf\n"
                    "include = /etc/samba/%m.conf\n")
    r = K.read(str(main))
    assert [(ln.path, ln.section, ln.name) for ln in r.lines] == [
        (str(inc), "global", "server signing"), (str(inc), "late", "path"), (str(main), "late", "map to guest")]
    assert r.per_client == [f"{main}:5"] and r.unread == []

    def refuse(path):
        if path == str(inc):
            raise PermissionError(13, "Permission denied")
        return K._read_text(path)
    assert K.read(str(main), text_of=refuse).unread == [str(inc)]


def test_a_share_parameter_in_global_reaches_only_the_shares_after_it(tmp_path):
    main = tmp_path / "smb.conf"
    main.write_text("[early]\npath = /e\n[global]\nguest ok = yes\n[late]\npath = /l\n[global]\nread only = no\n")
    r = K.read(str(main))
    assert K.inherited(s("guest ok"), r, "early") == []
    assert [ln.number for ln in K.inherited(s("guest ok"), r, "late")] == [4]
    assert K.inherited(s("read only"), r, "late") == []
    assert K.inherited(s("server signing"), r, "late") == []      # a global parameter is never a share's


def test_the_last_line_wins_and_an_inverted_alias_is_turned(tmp_path):
    main = tmp_path / "smb.conf"
    main.write_text("[pub]\nread only = yes\nwriteable = yes\n")
    r = K.read(str(main))
    assert K.read_value(s("read only"), K.events(s("read only"), r, "pub")) == "No"


# --------------------------------------------------------------------------
# testparm's answer
# --------------------------------------------------------------------------

DUMP = "[global]\n\tserver signing = required\n\tguest ok = No\n\n[pub]\n\tguest ok = Yes\n\tpath = /srv\n[Other One]\n"


def m():
    sections, order = K.parse_dump(DUMP)
    return K.Measure(True, "", [], sections, order)


def test_a_share_applies_its_own_value_else_global_s():
    got = m()
    assert K.applied(s("guest ok"), got, "pub") == "Yes"
    assert K.applied(s("guest ok"), got, "other one") == "No"
    assert K.applied(s("server signing"), got, "pub") == "required"
    assert K.shares(got) == ["pub", "Other One"]


def test_no_line_means_samba_s_own_value_never_a_disagreement(tmp_path):
    main = tmp_path / "smb.conf"
    main.write_text("[pub]\npath = /srv\n")
    f = K.facts(s("server signing"), "global", m(), K.read(str(main)))
    assert f.agree and f.read is None and f.applied == "required"
    main.write_text("[global]\nserver signing = disabled\n")
    f = K.facts(s("server signing"), "global", m(), K.read(str(main)))
    assert not f.agree and f.read == "disabled"


def test_what_changes_between_two_answers():
    before = m()
    after_s, order = K.parse_dump(DUMP.replace("required", "default").replace("[Other One]\n", "[new]\n"))
    after = K.Measure(True, "", [], after_s, order)
    got = K.changes(before, after)
    assert ("global", "server signing", "required", "default") in got
    assert ("other one", "", "", None) in got and ("new", "", None, "") in got
    assert not [c for c in got if c[0] == "pub"]


def test_testparm_absent_or_silent_is_said(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: None)
    assert K.measure("/x").reason == "absent" and K.check("/x").state == "absent"
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(K, "_run", lambda argv: (None, "", ""))
    assert K.measure("/x").reason == "timeout" and K.check("/x").state == "timeout"
    monkeypatch.setattr(K, "_run", lambda argv: (1, "", "Load smb config files from /x\nError loading services.\n"))
    got = K.measure("/x")
    assert (got.ok, got.reason, got.said) == (False, "failed", ["Error loading services."])


def test_broken_is_what_loaded_before_and_no_longer_does():
    ok, bad = K.Start("ok", 0), K.Start("failed", 1, ["Error loading services."])
    assert K.broken(ok, bad) and K.broken(ok, K.Start("timeout"))
    assert not K.broken(bad, bad) and not K.broken(K.Start("absent"), bad) and not K.broken(ok, ok)
    assert K.new_words(K.Start("ok", 0, ["a"]), K.Start("ok", 0, ["a", "b"])) == ["b"]


# --------------------------------------------------------------------------
# The real testparm (measured with 4.19.5)
# --------------------------------------------------------------------------

SAMPLE = {"bool": "yes", "account": "nobody", "list": "127.0.0.1", "path": "/srv/x", "text": "x", "mask": "0700"}


@needs_testparm
@pytest.mark.parametrize("setting", K.settings(), ids=lambda x: x.key)
def test_every_name_alias_scope_and_value_is_testparm_s(setting, tmp_path):
    conf = tmp_path / "smb.conf"
    value = setting.values[0] if setting.type == "choice" else SAMPLE[setting.type]
    section = "pub" if setting.scope == "share" else "global"
    for name in (setting.name,) + setting.aliases:
        conf.write_text(("[global]\n[pub]\npath = /x\n" if section == "pub" else "[global]\n") + f"{name} = {value}\n")
        got = K.measure(str(conf))
        assert got.ok, got.said
        want = K.canon(setting, value)
        if name in setting.inverted:
            want = "no" if want == "yes" else "yes"
        assert K.canon(setting, K.applied(setting, got, section)) == want, name
    for value in setting.values:
        conf.write_text(f"[global]\n{setting.name} = {value}\n")
        got = K.measure(str(conf))
        assert got.ok and not got.said, (value, got.said)


@needs_testparm
def test_a_global_parameter_in_a_share_is_ignored_and_said(tmp_path):
    conf = tmp_path / "smb.conf"
    conf.write_text("[global]\n[pub]\npath = /x\nserver signing = required\n")
    got = K.measure(str(conf))
    assert got.ok and K.applied(s("server signing"), got, "global") == "default"
    assert any("Global parameter server signing found in service section" in w for w in got.said)


@needs_testparm
def test_the_inheritance_bob_reads_is_testparm_s(tmp_path):
    conf = tmp_path / "smb.conf"
    conf.write_text("[early]\npath = /e\n[global]\nguest ok = yes\ncreate mask = 0700\n[late]\npath = /l\n"
                    "[global]\nread only = no\n")
    got, r = K.measure(str(conf)), K.read(str(conf))
    for sec in ("early", "late"):
        for name in ("guest ok", "read only", "create mask"):
            f = K.facts(s(name), sec, got, r)
            assert f.agree, (sec, name, f.read, f.applied)
    assert K.applied(s("guest ok"), got, "early") == "No" and K.applied(s("guest ok"), got, "late") == "Yes"
    assert K.applied(s("read only"), got, "late") == "Yes"


@needs_testparm
def test_an_unreadable_include_stops_testparm_and_is_named(tmp_path):
    import os
    if os.geteuid() == 0:
        pytest.skip("root reads every file")
    inc = tmp_path / "locked.conf"
    inc.write_text("server signing = required\n")
    inc.chmod(0)
    conf = tmp_path / "smb.conf"
    conf.write_text(f"[global]\ninclude = {inc}\n")
    try:
        assert not K.measure(str(conf)).ok
        assert K.read(str(conf)).unread == [str(inc)]
    finally:
        inc.chmod(0o600)


@needs_testparm
def test_predict_reads_a_copy_never_the_file(tmp_path):
    conf = tmp_path / "smb.conf"
    conf.write_text("[global]\nserver signing = disabled\n")
    got = K.predict(str(conf), "[global]\nserver signing = mandatory\n")
    assert got.ok and K.applied(s("server signing"), got, "global") == "required"
    assert conf.read_text() == "[global]\nserver signing = disabled\n"
    assert not K.predict(str(conf), "[global]\nserver signing = maybe\n").ok
