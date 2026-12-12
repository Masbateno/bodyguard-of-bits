"""v0.50.0 (B-078) — the assisted edit of APT: a value checked, BOB's
apt.conf file generated, a source entry changed where it is, a pin added,
changed, taken out (bob/apt_assist.py). Each generated text is also read by
the real apt, on a tree of the test's own."""

from __future__ import annotations

import pytest

from bob import apt_assist as A
from bob import apt_knowledge as K
from tests.test_v0500_apt_knowledge import needs_apt, tree  # noqa: F401 — the apt tree


def s(name):
    return K.lookup(name)


@pytest.mark.parametrize("name, value, why", [
    ("APT::Get::AllowUnauthenticated", "false", None), ("APT::Get::AllowUnauthenticated", "Yes", None),
    ("APT::Get::AllowUnauthenticated", "maybe", "not_bool"),
    ("APT::Periodic::Unattended-Upgrade", "1", None), ("APT::Periodic::Unattended-Upgrade", "always", None),
    ("APT::Periodic::Unattended-Upgrade", "1d", "not_interval"), ("APT::Periodic::Unattended-Upgrade", "-1", "not_interval"),
    ("Unattended-Upgrade::MailReport", "on-change", None), ("Unattended-Upgrade::MailReport", "never", "not_a_choice"),
    ("Unattended-Upgrade::Automatic-Reboot-Time", "02:00", None), ("Unattended-Upgrade::Automatic-Reboot-Time", "now", None),
    ("Unattended-Upgrade::Automatic-Reboot-Time", "25:00", "not_time"),
    ("APT::Sandbox::User", "_apt", None), ("APT::Sandbox::User", "Root!", "not_account"),
    ("Acquire::http::Proxy", 'http://a"b', "characters"), ("Acquire::http::Proxy", "http://a b", "characters"),
    ("Acquire::http::Proxy", "http://proxy.invalid:3128", None), ("Unattended-Upgrade::Mail", "", "empty"),
    ("DPkg::Post-Invoke", "x", "read_only"), ("Unattended-Upgrade::Origins-Pattern", "x", "read_only"),
])
def test_a_value_typed_is_checked(name, value, why):
    assert A.check_value(s(name), value) == why


def test_the_line_written_a_boolean_always_spelled_the_same():
    assert A.line_for(s("APT::Get::AllowUnauthenticated"), "No") == 'APT::Get::AllowUnauthenticated "false";'
    assert A.line_for(s("APT::Periodic::Unattended-Upgrade"), "1") == 'APT::Periodic::Unattended-Upgrade "1";'


def test_bob_s_file_made_with_its_head_then_changed_in_place():
    one = A.generate("", {"unattended": "1", "reboot": "yes"})
    assert one.startswith(A.BOB_HEAD) and one.endswith(
        A.MARK + '\nAPT::Periodic::Unattended-Upgrade "1";\nUnattended-Upgrade::Automatic-Reboot "true";\n')
    two = A.generate(one, {"reboot": "false", "unattended": None, "autoclean": "7"})
    assert 'Unattended-Upgrade::Automatic-Reboot "false";' in two and "Unattended-Upgrade\"" not in two
    assert "APT::Periodic::Unattended-Upgrade" not in two and two.count(A.MARK) == 1
    assert two.endswith('APT::Periodic::AutocleanInterval "7";\n')
    assert A.current(s("Unattended-Upgrade::Automatic-Reboot"), two) == "false"


def test_a_line_set_again_after_it_is_never_changed_in_place():
    text = 'APT::Install-Recommends "true";\nAPT { Install-Recommends "true"; };\n'
    new = A.generate(text, {"install_recommends": "false"})
    assert new.startswith(text) and new.endswith(A.MARK + '\nAPT::Install-Recommends "false";\n')


def test_a_line_holding_more_than_its_statement_is_never_rewritten():
    text = '/* note\n */ APT::Install-Recommends "true";\nAPT::Install-Suggests "1"; APT::Sandbox::User "_apt";\n'
    new = A.generate(text, {"install_recommends": "false", "install_suggests": "false"})
    assert new.startswith(text)
    assert A.current(s("APT::Install-Recommends"), new) == "false"
    assert A.current(s("APT::Install-Suggests"), new) == "false"


def test_a_setting_bob_never_writes_is_refused():
    with pytest.raises(ValueError):
        A.generate("", {"dpkg_post_invoke": "x"})


@needs_apt
def test_what_bob_writes_apt_reads(tree):
    every = {x.key: ("true" if x.type == "bool" else "1" if x.type == "interval" else x.values[0] if x.values
                     else "02:00" if x.key == "reboot_time" else "_apt" if x.key == "sandbox_user"
                     else "http://proxy.invalid:3128" if "proxy" in x.key else "root")
             for x in K.settings() if x.editable}
    (tree / "apt.conf.d" / "99bob").write_text(A.generate("", every))
    m = K.measure()
    assert m.ok, m.said
    for key, value in every.items():
        x = K.lookup(key)
        assert K.same(x, A.written_value(x, value), K.applied(x, m)), key


# --------------------------------------------------------------------------
# A source entry
# --------------------------------------------------------------------------

LIST = ("deb http://example.invalid/a stable main # mine\n"
        "# deb [trusted=yes arch=amd64] http://example.invalid/b stable main\n")
DEB822 = ("Types: deb\nURIs: http://example.invalid/e\nSuites: stable\nComponents: main\nTrusted: yes\n\n"
          "Types: deb\nURIs: http://example.invalid/f\nSuites: stable\nComponents: main\nEnabled: no\n"
          "Signed-By:\n -----BEGIN PGP PUBLIC KEY BLOCK-----\n x\n")


def test_a_one_line_entry_switched_off_and_on():
    a, b = K.parse_list("f.list", LIST)
    assert A.change_entry(LIST, a, enabled=False).splitlines()[0] == "# deb http://example.invalid/a stable main # mine"
    on = A.change_entry(LIST, b, enabled=True, drop=("trusted",), signed_by="/usr/share/keyrings/x.gpg")
    assert on.splitlines() == ["deb http://example.invalid/a stable main # mine",
                               "deb [ arch=amd64 signed-by=/usr/share/keyrings/x.gpg ] http://example.invalid/b stable main"]


def test_a_deb822_stanza_changed_field_by_field():
    e, f = K.parse_deb822("x.sources", DEB822)
    new = A.change_entry(DEB822, e, enabled=False, drop=("trusted",), signed_by="/k.gpg")
    assert new.split("\n\n")[0] == ("Types: deb\nURIs: http://example.invalid/e\nSuites: stable\nComponents: main\n"
                                    "Enabled: no\nSigned-By: /k.gpg")
    assert new.split("\n\n")[1] == DEB822.split("\n\n")[1]
    back = A.change_entry(DEB822, f, enabled=True)
    assert "Enabled" not in back.split("\n\n")[1] and "-----BEGIN PGP" in back
    with pytest.raises(ValueError, match="signed_by_embedded"):
        A.change_entry(DEB822, f, signed_by="/k.gpg")


@pytest.mark.parametrize("value, why", [("/usr/share/keyrings/x.gpg", None), ("x.gpg", "not_a_path"),
                                        ("/a b", "not_a_path"), ("", "empty"), ("/a]", "not_a_path")])
def test_signed_by_is_a_full_path(value, why):
    assert A.check_signed_by(value) == why


@needs_apt
def test_apt_reads_the_entries_as_changed(tree):
    (tree / "sources.list").write_text(LIST)
    (tree / "sources.list.d" / "x.sources").write_text(DEB822.split("Signed-By")[0])
    a, b = K.parse_list(str(tree / "sources.list"), LIST)
    (tree / "sources.list").write_text(A.change_entry(LIST, b, enabled=True, drop=("trusted",)))
    e, f = K.parse_deb822(str(tree / "sources.list.d" / "x.sources"), DEB822.split("Signed-By")[0])
    x = tree / "sources.list.d" / "x.sources"
    x.write_text(A.change_entry(x.read_text(), e, enabled=False))
    # Positions are the text's: read again after each change (a line was added).
    f = K.parse_deb822(str(x), x.read_text())[1]
    x.write_text(A.change_entry(x.read_text(), f, enabled=True))
    read, said = K.read_entries()
    assert read == {f"{tree}/sources.list:1", f"{tree}/sources.list:2", f"{x}:2"}, said


# --------------------------------------------------------------------------
# A pin
# --------------------------------------------------------------------------

@pytest.mark.parametrize("package, pin, priority, why", [
    ("snapd", "release a=*", "-10", None), ("*", 'origin "example.invalid"', "990", None),
    ("", "release a=*", "1", "empty"), ("x", "anything", "1", "not_a_pin"), ("x", "release a=*", "high", "not_a_priority"),
])
def test_a_pin_typed_is_checked(package, pin, priority, why):
    assert A.check_pin(package, pin, priority) == why


def test_pins_added_changed_and_taken_out_in_bob_s_file():
    one = A.add_pin("", "snapd", "release a=*", "-10")
    two = A.add_pin(one, "*", 'origin "example.invalid"', "100")
    assert two.startswith(A.PREFS_HEAD)
    first, second = K.parse_prefs("p", two)
    assert (first.package, second.pin, second.priority) == ("snapd", 'origin "example.invalid"', "100")
    assert K.parse_prefs("p", A.set_priority(two, second, "900"))[1].priority == "900"
    left = A.remove_pin(two, first)
    assert [p.package for p in K.parse_prefs("p", left)] == ["*"] and left.startswith(A.PREFS_HEAD)


@needs_apt
def test_apt_reads_bob_s_pins(tree):
    (tree / "preferences.d" / "00bob").write_text(A.add_pin("", "snapd", "release a=*", "-10"))
    assert K.check("prefs").state == "ok"
    (tree / "preferences.d" / "00bob").write_text("Package snapd\n")
    assert K.check("prefs").state == "failed"


def test_an_entry_is_changed_only_as_the_file_holds_it_now():
    e = K.parse_list("f.list", LIST)[0]
    assert A.entry_in(LIST, e) == e
    assert A.entry_in("deb http://example.invalid/z stable main\n" + LIST, e) is None
    f = K.parse_deb822("x.sources", DEB822)[1]
    moved = DEB822.replace("Trusted: yes\n", "Trusted: yes\nX-A: 1\n")
    assert A.entry_in(moved, f).number == f.number + 1
