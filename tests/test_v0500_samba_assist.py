"""v0.50.0 (B-079) — the assisted edit of Samba: a value checked, smb.conf's
new text for a section's parameters, a share created, a share removed
(bob/samba_assist.py). Where testparm is installed, what BOB writes is read
by it too, on the test's own files.
"""

from __future__ import annotations

import pytest

from bob import samba_assist as A
from bob import samba_knowledge as K
from tests.test_v0500_samba_knowledge import SAMPLE, needs_testparm


def s(name):
    return K.lookup(name)


@pytest.mark.parametrize("name, value, section, why", [
    ("server signing", "required", "global", None), ("server signing", "REQUIRED", "global", None),
    ("server signing", "maybe", "global", "not_a_choice"), ("server signing", "required", "pub", "global_only"),
    ("server signing", "required # x", "global", "characters"), ("guest ok", "yes", "pub", None),
    ("guest ok", "maybe", "pub", "not_bool"), ("guest ok", "yes;", "pub", "characters"),
    ("create mask", "0640", "pub", None), ("create mask", "640", "pub", None), ("create mask", "0800", "pub", "not_mask"),
    ("path", "/srv/x", "pub", None), ("path", "%H", "homes", None), ("path", "srv", "pub", "not_a_path"),
    ("force user", "nobody", "pub", None), ("force user", "no body", "pub", "not_account"),
    ("comment", "a # is kept", "pub", None), ("comment", "ends with \\", "pub", "characters"),
    ("comment", "two\nlines", "pub", "characters"), ("valid users", "", "pub", "empty"),
    ("hosts allow", "192.0.2. 127.0.0.1", "global", None),
])
def test_a_value_typed_is_checked(name, value, section, why):
    assert A.check_value(s(name), value, section) == why


def test_the_value_written_is_spelled_as_the_base_says():
    assert A.line_for(s("guest ok"), "TRUE") == "   guest ok = yes"
    assert A.line_for(s("map to guest"), "bad user") == "   map to guest = Bad User"


def conf(tmp_path, text):
    main = tmp_path / "smb.conf"
    main.write_text(text)
    return str(main)


def test_a_value_changed_in_place_keeps_every_other_line(tmp_path):
    text = "# head\n[global]\n\tworkgroup = WG\n\tserver signing = disabled ; old\n\n[pub]\n   path = /srv\n"
    main = conf(tmp_path, text)
    new = A.generate(main, text, "global", {"server_signing": "required"})
    assert new == text.replace("\tserver signing = disabled ; old", "\tserver signing = required")


def test_a_new_value_goes_at_the_end_of_the_first_global_block(tmp_path):
    # A share parameter in a later [global] would reach no share declared
    # before it (measured): BOB writes it before the shares.
    text = "[global]\n   workgroup = WG\n\n# the share\n[pub]\n   path = /srv\n\n[global]\n   x = 1\n"
    main = conf(tmp_path, text)
    new = A.generate(main, text, "global", {"guest_ok": "no"})
    assert new.splitlines()[:3] == ["[global]", "   workgroup = WG", "   guest ok = no"]
    assert new.count("guest ok") == 1


def test_a_share_value_goes_in_its_last_block(tmp_path):
    text = "[pub]\n   path = /srv\n[global]\n[pub]\n   comment = c\n; next\n[other]\n   path = /o\n"
    main = conf(tmp_path, text)
    new = A.generate(main, text, "pub", {"read_only": "yes"})
    assert new.splitlines()[3:7] == ["[pub]", "   comment = c", "   read only = yes", "; next"]


def test_no_global_section_one_is_made_before_the_first_share(tmp_path):
    text = "# head\n[pub]\n   path = /srv\n"
    main = conf(tmp_path, text)
    new = A.generate(main, text, "global", {"server_signing": "required"})
    assert new == "# head\n[global]\n   server signing = required\n\n[pub]\n   path = /srv\n"


def test_a_line_set_again_after_or_joined_is_never_changed_in_place(tmp_path):
    inc = tmp_path / "inc.conf"
    inc.write_text("server signing = auto\n")
    text = f"[global]\n   server signing = disabled\n   include = {inc}\n   map to guest = \\\n   Bad User\n"
    main = conf(tmp_path, text)
    new = A.generate(main, text, "global", {"server_signing": "required", "map_to_guest": "Never"})
    assert new.startswith(text.rstrip("\n"))
    assert new.endswith("   server signing = required\n   map to guest = Never\n")


def test_a_value_taken_out_removes_its_lines_of_its_own_only(tmp_path):
    text = "[pub]\n   path = /srv\n   writeable = yes\n   read only = \\\n no\n   guest ok = yes\n"
    main = conf(tmp_path, text)
    new = A.generate(main, text, "pub", {"read_only": None, "guest_ok": None})
    assert new == "[pub]\n   path = /srv\n   read only = \\\n no\n"


def test_never_a_global_parameter_in_a_share_nor_a_setting_outside_the_base(tmp_path):
    text = "[pub]\n   path = /srv\n"
    main = conf(tmp_path, text)
    with pytest.raises(ValueError, match="never in a share"):
        A.generate(main, text, "pub", {"server_signing": "required"})
    with pytest.raises(ValueError):
        A.generate(main, text, "pub", {"log_level": "3"})
    with pytest.raises(ValueError, match="no such share"):
        A.generate(main, text, "nope", {"guest_ok": "no"})


@pytest.mark.parametrize("name, why", [("data", None), ("My Data", None), ("", "empty"), ("a]b", "characters"),
                                       ("PUB", "share_exists"), ("Global", "share_exists"), ("x" * 81, "characters")])
def test_a_share_s_name_is_checked(name, why):
    assert A.check_share_name(name, ["pub"]) == why


def test_a_share_added_at_the_end(tmp_path):
    new = A.add_share("[global]\n   workgroup = WG\n\n\n", "My  Data", {"path": "/srv/d", "read_only": "no"})
    assert new == "[global]\n   workgroup = WG\n\n[My Data]\n   path = /srv/d\n   read only = no\n"
    assert A.add_share("", "d", {"path": "/d"}) == "[d]\n   path = /d\n"
    with pytest.raises(ValueError):
        A.add_share("", "d", {"server_signing": "required"})


def test_a_share_removed_with_its_comment_and_every_block(tmp_path):
    text = ("[global]\n   workgroup = WG\n\n# the public share\n; shared by all\n[pub]\n   path = /srv\n\n"
            "# the other share\n[other]\n   path = /o\n\n[PUB]\n   comment = again\n")
    new = A.remove_share(text, "pub")
    assert new == "[global]\n   workgroup = WG\n\n# the other share\n[other]\n   path = /o\n"
    with pytest.raises(ValueError):
        A.remove_share(text, "global")
    with pytest.raises(ValueError):
        A.remove_share(text, "nope")


def test_a_share_with_lines_elsewhere_is_named(tmp_path):
    inc = tmp_path / "inc.conf"
    inc.write_text("[pub]\n   comment = x\n")
    text = f"[pub]\n   path = /srv\ninclude = {inc}\n"
    main = conf(tmp_path, text)
    assert A.share_elsewhere(main, text, "pub") == [f"{inc}:2"]
    assert A.share_elsewhere(main, "[pub]\n   path = /srv\n", "pub") == []


# --------------------------------------------------------------------------
# What BOB writes, testparm reads (measured with 4.19.5)
# --------------------------------------------------------------------------

@needs_testparm
def test_every_value_bob_writes_testparm_applies(tmp_path):
    text = "[global]\n   workgroup = WG\n\n[pub]\n   path = /srv/pub\n"
    main = conf(tmp_path, text)
    glob = {x.key: (x.values[-1] if x.type == "choice" else SAMPLE[x.type]) for x in K.settings() if x.scope == "global"}
    share = {x.key: (x.values[0] if x.type == "choice" else SAMPLE[x.type]) for x in K.settings() if x.scope == "share"}
    new = A.generate(main, text, "global", glob)
    new = A.generate(main, new, "pub", share)
    got = K.predict(main, new)
    assert got.ok, got.said
    assert not [w for w in got.said if "Global parameter" in w or "Ignoring" in w], got.said
    for section, answers in (("global", glob), ("pub", share)):
        for key, value in answers.items():
            x = K.lookup(key)
            assert K.same(x, A.written_value(x, value), K.applied(x, got, section)), (section, key)


@needs_testparm
def test_a_new_share_and_a_removed_one_as_testparm_reads_them(tmp_path):
    text = "[global]\n   guest ok = yes\n\n[pub]\n   path = /srv/pub\n"
    main = conf(tmp_path, text)
    before = K.measure(main)
    added = A.add_share(text, "data", {"path": "/srv/data", "read_only": "no"})
    got = K.predict(main, added)
    assert K.shares(got) == ["pub", "data"]
    assert K.applied(s("guest ok"), got, "data") == "Yes"          # declared after [global]: it inherits
    assert ("data", "", None, "") in K.changes(before, got)
    gone = K.predict(main, A.remove_share(text, "pub"))
    assert K.shares(gone) == [] and ("pub", "", "", None) in K.changes(before, gone)
