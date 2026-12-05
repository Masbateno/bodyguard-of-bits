"""v0.48.0 (B-071) — the assisted edit's engine (bob/ssh_assist.py): the text
generated from the form's answers keeps every line the form does not know, a
new directive goes before the first Match (the client: a new Host block
before Host *), and the checks against locking oneself out."""

from __future__ import annotations

from pathlib import Path

import pytest

from bob import ssh_assist as A
from bob import ssh_knowledge as K
from bob.config_files import File

UBUNTU = """# This is the sshd server system-wide configuration file.
Include /etc/ssh/sshd_config.d/*.conf

#PermitRootLogin prohibit-password
PasswordAuthentication yes   # for now
KbdInteractiveAuthentication no
UsePAM yes
X11Forwarding yes

# Example of overriding settings on a per-user basis
Match User anoncvs
\tX11Forwarding no
\tPermitTTY no
"""


# -- the server ---------------------------------------------------------------

def test_a_value_changed_on_its_own_line_every_other_line_kept():
    new = A.generate_server(UBUNTU, {"PasswordAuthentication": ["no"]})
    assert new == UBUNTU.replace("PasswordAuthentication yes   # for now", "PasswordAuthentication no")


def test_a_new_directive_goes_before_the_first_match_never_into_it():
    new = A.generate_server(UBUNTU, {"PermitRootLogin": ["no"], "MaxAuthTries": ["3"]})
    before, after = new.split("Match User anoncvs")
    assert "PermitRootLogin no\nMaxAuthTries 3\n\n" in before
    assert "PermitRootLogin" not in after and "MaxAuthTries" not in after
    assert "#PermitRootLogin prohibit-password" in before      # the comment kept


def test_a_field_set_only_in_a_match_block_is_added_globally_the_block_untouched():
    new = A.generate_server(UBUNTU, {"X11Forwarding": ["no"]})
    assert new.count("X11Forwarding no") == 2 and "X11Forwarding yes" not in new
    assert "\tX11Forwarding no\n\tPermitTTY no" in new


def test_without_match_the_new_lines_go_at_the_end_after_a_blank_line():
    new = A.generate_server("Port 22\n", {"LogLevel": ["verbose"]})
    assert new == "Port 22\n\nLogLevel VERBOSE\n"      # a choice as the manual spells it


def test_an_empty_file_starts_from_nothing():
    assert A.generate_server("", {"PermitRootLogin": ["no"]}) == "PermitRootLogin no\n"


def test_none_removes_the_field_s_global_lines_only():
    text = "X11Forwarding yes\nX11Forwarding no\nMatch all\n  X11Forwarding no\n"
    assert A.generate_server(text, {"X11Forwarding": None}) == "Match all\n  X11Forwarding no\n"


def test_port_goes_one_per_line_and_allowusers_on_one_line():
    text = "Port 22\nAllowUsers a\nPort 2222\nAllowUsers b\n"
    new = A.generate_server(text, {"Port": ["22", "2200"], "AllowUsers": ["a", "c"]})
    assert new == "Port 22\nPort 2200\nAllowUsers a c\n"


def test_an_alias_keeps_its_spelling():
    new = A.generate_server("ChallengeResponseAuthentication yes\n", {"KbdInteractiveAuthentication": ["no"]})
    assert new == "ChallengeResponseAuthentication no\n"


def test_current_reads_the_global_lines_and_names_the_blocks():
    d = K.lookup("sshd", "X11Forwarding")
    cur = A.current(UBUNTU, d)
    assert cur.values == ["yes"] and cur.numbers == [8]
    assert cur.in_blocks == [(12, "Match User anoncvs")]


@pytest.mark.parametrize("name,values,why", [
    ("PermitRootLogin", ["maybe"], "not_a_choice"),
    ("MaxAuthTries", ["3x"], "not_a_number"),
    ("Port", ["70000"], "not_a_port"),
    ("LoginGraceTime", ["1 minute"], "not_a_time"),
    ("LoginGraceTime", ["1m30s"], None),
    ("AllowUsers", ["a#b"], "characters"),
    ("AllowUsers", ['"a"'], "characters"),
    ("PermitRootLogin", ["no", "yes"], "one_value"),
    ("AllowUsers", [], "empty"),
    ("LogLevel", ["verbose"], None),
])
def test_a_value_typed_is_checked_before_anything_is_generated(name, values, why):
    assert A.check_value(K.lookup("sshd", name), values) == why


@pytest.mark.parametrize("value", ["192.0.2.1#x", "a b\nPort 22", 'h"x'])
def test_a_text_value_never_carries_a_hash_a_quote_or_a_line_break(value):
    # HostName is free text: the only check that stands between "#" and the
    # file (sshd and ssh cut a value at an unquoted #).
    assert A.check_value(K.lookup("ssh", "HostName"), [value]) == "characters"
    assert A.check_value(K.lookup("ssh", "HostName"), ["192.0.2.1"]) is None


def test_the_form_never_offers_a_cryptographic_list_and_every_field_is_in_the_base():
    fields = [K.lookup("sshd", n) for _g, names in A.SERVER_GROUPS for n in names]
    keys = {d.key for d in fields}
    assert None not in fields and None not in A.client_fields()
    assert not keys & {"ciphers", "macs", "kexalgorithms", "hostkeyalgorithms"}


# -- the client ---------------------------------------------------------------

CLIENT = """# mine
Host web
    HostName 192.0.2.10
    User deploy

Host *
    ServerAliveInterval 30
"""


def test_the_client_s_host_blocks_are_read_with_their_fields():
    bl = A.blocks(CLIENT)
    assert [(b.patterns, b.at, b.end) for b in bl] == [("web", 1, 5), ("*", 5, 7)]
    assert bl[0].values(K.lookup("ssh", "User")) == ["deploy"]


def test_a_new_host_block_goes_before_host_star():
    new = A.generate_client(CLIENT, None, "db", {"HostName": ["192.0.2.20"], "Port": ["2222"],
                                                  "User": None})
    assert new.index("Host db") < new.index("Host *")
    assert "Host db\n    HostName 192.0.2.20\n    Port 2222\n\nHost *" in new


def test_a_new_host_block_without_host_star_goes_at_the_end():
    assert A.generate_client("Host a\n  User x\n", None, "b", {"User": ["y"]}) == \
        "Host a\n  User x\n\nHost b\n    User y\n"


def test_an_existing_block_changed_on_its_lines_new_ones_after_its_last():
    bl = A.blocks(CLIENT)[0]
    new = A.generate_client(CLIENT, bl, "web www", {"User": ["admin"], "IdentitiesOnly": ["yes"],
                                                    "HostName": None})
    assert new == ("# mine\nHost web www\n    User admin\n    IdentitiesOnly yes\n\n"
                   "Host *\n    ServerAliveInterval 30\n")


def test_identityfile_one_per_line():
    new = A.generate_client("", None, "x", {"IdentityFile": ["~/.ssh/a", "~/.ssh/b"]})
    assert new == "Host x\n    IdentityFile ~/.ssh/a\n    IdentityFile ~/.ssh/b\n"


@pytest.mark.parametrize("patterns", ["", "  ", "a # b", "a\nb"])
def test_a_block_s_patterns_are_checked(patterns):
    with pytest.raises(ValueError):
        A.generate_client(CLIENT, None, patterns, {})


# -- what will win --------------------------------------------------------------

def test_effective_says_a_drop_in_read_first_wins_over_the_main_file(tmp_path):
    main = tmp_path / "sshd_config"
    drop = tmp_path / "sshd_config.d" / "50-cloud.conf"
    files = [File("ssh", main, "main", "sshd", "readable"),
             File("ssh", drop, "include", "sshd", "readable", via=str(main))]
    texts = {str(main): f"Include {tmp_path}/sshd_config.d/*.conf\nPasswordAuthentication yes\n",
             str(drop): "PasswordAuthentication yes\n"}
    new = A.generate_server(texts[str(main)], {"PasswordAuthentication": ["no"]})
    got = A.effective("sshd", files, lambda f: texts[str(f.path)], str(main), new,
                      ["PasswordAuthentication", "PermitRootLogin"], {"permitrootlogin": ["prohibit-password"]})
    assert got["passwordauthentication"] == (["yes"], f"line:{drop}:1")
    assert got["permitrootlogin"] == (["prohibit-password"], "default")


def test_effective_is_unknown_when_a_file_was_not_read():
    files = [File("ssh", Path("/etc/ssh/sshd_config"), "main", "sshd", "readable"),
             File("ssh", Path("/etc/ssh/sshd_config.d/x.conf"), "include", "sshd", "unreadable",
                  via="/etc/ssh/sshd_config")]
    got = A.effective("sshd", files, lambda f: "Include /etc/ssh/sshd_config.d/*.conf\n",
                      "/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n",
                      ["Port"], {})
    assert got["port"] == (None, "unknown")


# -- locking oneself out ----------------------------------------------------------

YES = {"passwordauthentication": ["yes"], "kbdinteractiveauthentication": ["no"],
       "pubkeyauthentication": ["yes"]}
KEYS_ONLY = dict(YES, passwordauthentication=["no"])


def _risks(after, changed, own=1, others=None, caller="ann", groups=("ann",), before=YES):
    return [(r.level, r.key) for r in A.risks(before, after, set(changed), caller, set(groups), own,
                                               {} if others is None else others)]


def test_keys_only_without_a_key_of_one_s_own_is_refused():
    assert ("refuse", "own_no_key") in _risks(KEYS_ONLY, {"passwordauthentication"}, own=0)


def test_keys_only_with_a_key_and_every_other_account_keyed_passes():
    assert _risks(KEYS_ONLY, {"passwordauthentication"}, own=2, others={"bob": 1}) == []


def test_other_accounts_without_a_key_or_not_read_need_a_confirmation_apart():
    got = A.risks(YES, KEYS_ONLY, {"passwordauthentication"}, "ann", {"ann"}, 1, {"bob": 0, "cy": None})
    assert [(r.level, r.key, r.vars) for r in got] == [
        ("confirm", "others_no_key", {"accounts": "bob"}),
        ("confirm", "others_some_unread", {"accounts": "cy"})]
    unread = A.risks(YES, KEYS_ONLY, {"passwordauthentication"}, "ann", {"ann"}, None, None)
    assert [(r.level, r.key) for r in unread] == [("confirm", "own_keys_unread"), ("confirm", "others_unread")]


def test_no_method_left_is_refused():
    after = dict(KEYS_ONLY, pubkeyauthentication=["no"])
    assert ("refuse", "no_method") in _risks(after, {"pubkeyauthentication"})


def test_allowusers_without_the_caller_is_refused_a_pattern_or_user_at_host_counts():
    assert _risks(dict(YES, allowusers=["bob"]), {"allowusers"}) == [("refuse", "not_allowed_user")]
    assert _risks(dict(YES, allowusers=["a*", "bob"]), {"allowusers"}) == []
    assert _risks(dict(YES, allowusers=["ann@192.0.2.*"]), {"allowusers"}) == []
    assert _risks(dict(YES, allowusers=["*", "!ann"]), {"allowusers"}) == [("refuse", "not_allowed_user")]


def test_allowgroups_and_deny_lists_judge_the_caller_s_groups():
    assert _risks(dict(YES, allowgroups=["sshusers"]), {"allowgroups"}, groups=("ann", "adm")) == \
        [("refuse", "not_allowed_group")]
    assert _risks(dict(YES, allowgroups=["adm"]), {"allowgroups"}, groups=("ann", "adm")) == []
    assert _risks(dict(YES, denyusers=["an?"]), {"denyusers"}) == [("refuse", "denied_user")]
    assert _risks(dict(YES, denygroups=["adm"]), {"denygroups"}, groups=("adm",)) == [("refuse", "denied_group")]


def test_a_port_or_an_address_changed_asks_apart():
    assert _risks(dict(YES, port=["2222"]), {"port"}, before=dict(YES, port=["22"])) == [("confirm", "port")]
    assert _risks(dict(YES, listenaddress=["192.0.2.1"]), {"listenaddress"}) == [("confirm", "listen")]


def test_root_s_own_session_and_permitrootlogin_no():
    assert _risks(dict(YES, permitrootlogin=["no"]), {"permitrootlogin"}, caller="root") == \
        [("confirm", "root_session")]
    assert _risks(dict(YES, permitrootlogin=["no"]), {"permitrootlogin"}) == []


def test_keys_only_is_checked_when_the_value_before_was_not_measured():
    # Found writing the screen's tests: sshd -T not measured (or silent on
    # a directive) left "before" unknown, and the check was skipped.
    got = A.risks({}, KEYS_ONLY, {"passwordauthentication"}, "ann", {"ann"}, 0, {})
    assert [(r.level, r.key) for r in got] == [("refuse", "own_no_key")]
    keys_before = dict(KEYS_ONLY)
    assert A.risks(keys_before, KEYS_ONLY, {"passwordauthentication"}, "ann", {"ann"}, 0, {}) == []
