"""v0.51.0 — the CUPS directives read as cupsd reads them, and written: the
top level only (a line inside a ``<Location>`` or ``<Policy>`` block is the
block's), the last line winning except Listen and Port, every line of which
cupsd listens on (measured with cups 2.4.10, Debian 13, 12 December 2026:
``LogLevel debug`` then ``LogLevel warn`` wrote no debug line, the other
order 22; two Listen lines were both bound)."""

from __future__ import annotations

import pytest

from bob import cups_knowledge as K

TEXT = ("# a comment\nLogLevel debug\nListen localhost:631\n<Location />\n  Listen 0.0.0.0:631\n"
        "  Order allow,deny\n</Location>\nListen /run/cups/cups.sock\nBrowsing On\nLogLevel warn\n")


def s(name):
    return K.lookup(name)


def test_the_base_holds_the_directives_decided_with_the_user():
    assert [x.name for x in K.settings()] == [
        "Listen", "Port", "Browsing", "BrowseLocalProtocols", "DefaultShared", "WebInterface", "DefaultAuthType",
        "DefaultEncryption", "LogLevel", "MaxLogSize", "SystemGroup"]
    assert {x.name for x in K.settings() if x.file == "files"} == {"SystemGroup"}
    assert {x.name for x in K.settings() if x.multi} == {"Listen", "Port"}
    assert {x.group for x in K.settings()} == set(K.GROUPS)


def test_a_name_is_found_whatever_its_case():
    assert s("loglevel") == s("LOGLEVEL") is not None and s("log_level").name == "LogLevel"
    assert s("Nonsense") is None


def test_a_block_s_lines_are_the_block_s():
    assert [(ln.number, ln.name) for ln in K.read(TEXT)] == [
        (2, "LogLevel"), (3, "Listen"), (8, "Listen"), (9, "Browsing"), (10, "LogLevel")]


def test_the_last_line_wins_listen_counts_each():
    assert K.values(s("LogLevel"), TEXT) == ["warn"]
    assert K.values(s("Listen"), TEXT) == ["localhost:631", "/run/cups/cups.sock"]
    assert K.values(s("WebInterface"), TEXT) == []


@pytest.mark.parametrize("name, value, why", [
    ("Browsing", "", "empty"), ("Browsing", "maybe", "not_bool"), ("Browsing", "yes # no", "characters"),
    ("LogLevel", "loud", "not_a_choice"), ("Port", "0", "not_port"), ("Port", "65536", "not_port"),
    ("Port", "x", "not_port"), ("MaxLogSize", "1t", "not_size"), ("SystemGroup", "lp admin!", "not_groups"),
    ("Listen", "localhost", "not_listen"), ("Listen", ":631", "not_listen"), ("Listen", "h:99999", "not_listen"),
    ("Listen", "/run/a b", "characters"),
])
def test_a_value_cupsd_would_not_read_is_refused(name, value, why):
    assert K.check_value(s(name), value) == why


@pytest.mark.parametrize("name, value", [
    ("Browsing", "off"), ("LogLevel", "WARN"), ("Port", "631"), ("MaxLogSize", "0"), ("MaxLogSize", "1m"),
    ("SystemGroup", "lpadmin wheel"), ("Listen", "localhost:631"), ("Listen", "[::1]:631"),
    ("Listen", "*:631"), ("Listen", "/run/cups/cups.sock"),
])
def test_a_value_cupsd_reads_passes(name, value):
    assert K.check_value(s(name), value) is None


def test_written_in_the_base_s_spelling():
    assert K.written_value(s("Browsing"), "on") == "Yes" and K.written_value(s("Browsing"), "false") == "No"
    assert K.written_value(s("DefaultEncryption"), "required") == "Required"
    assert K.written_value(s("SystemGroup"), " lpadmin   wheel ") == "lpadmin wheel"


def test_a_value_changes_the_last_line_only():
    new = K.generate(s("LogLevel"), TEXT, "error")
    assert new.splitlines()[1] == "LogLevel debug" and new.splitlines()[9] == "LogLevel error"
    assert K.values(s("LogLevel"), new) == ["error"]


def test_an_absent_value_is_added_at_the_end_never_inside_a_block():
    new = K.generate(s("WebInterface"), TEXT.replace("LogLevel warn\n", "</Location>\n\n\n"), "yes")
    assert new.endswith("</Location>\nWebInterface Yes\n")
    assert K.values(s("WebInterface"), new) == ["Yes"]


def test_listen_takes_its_list_on_its_first_line_the_block_untouched():
    new = K.generate(s("Listen"), TEXT, ["localhost:631", "192.0.2.10:631"])
    lines = new.splitlines()
    assert lines[2:4] == ["Listen localhost:631", "Listen 192.0.2.10:631"]
    assert "  Listen 0.0.0.0:631" in lines and "Listen /run/cups/cups.sock" not in lines
    assert K.values(s("Listen"), new) == ["localhost:631", "192.0.2.10:631"]


def test_taken_out_every_top_level_line_goes():
    new = K.generate(s("LogLevel"), TEXT, None)
    assert "LogLevel" not in new and new.count("\n") == TEXT.count("\n") - 2
    assert K.generate(s("Listen"), TEXT, None).count("Listen") == 1       # the block's


def test_a_bad_value_is_never_written():
    with pytest.raises(ValueError):
        K.generate(s("Port"), TEXT, ["70000"])
    with pytest.raises(ValueError):
        K.generate(s("LogLevel"), TEXT, ["warn", "debug"])


def test_every_directive_has_its_three_texts():
    from bob import i18n
    before = i18n.current_lang()
    try:
        for lang in ("en", "fr"):
            i18n.init(lang)
            for x in K.settings():
                for part in ("what", "why", "danger"):
                    assert i18n.t(x.text_key(part)) != x.text_key(part)
    finally:
        i18n.init(before)


# --------------------------------------------------------------------------
# <Location> access, read conservatively (B-112)
# --------------------------------------------------------------------------

def _grant(block):
    """The grant of the single Location in *block*."""
    locs = K.locations(block)
    assert len(locs) == 1
    return locs[0].grant


def test_require_all_granted_is_read_as_open_to_all():
    assert _grant("<Location /admin>\n  Require all granted\n</Location>\n") == "all"


def test_require_all_granted_with_an_authtype_is_unknown_not_open():
    # v0.56.0 (review follow-up, 19 December 2026) — `Require all granted` grants
    # authorization to everyone, but an AuthType under the default Satisfy (all)
    # may still demand the scheme; BOB does not model whether cupsd enforces it,
    # so it must not claim "open to all with no authentication". Satisfy any does
    # lift the auth requirement, so there the unconditional grant is read "all".
    assert _grant("<Location /admin>\n  AuthType Basic\n  Require all granted\n</Location>\n") == "unknown"
    assert _grant("<Location /admin>\n  AuthType Default\n  Require all granted\n</Location>\n") == "unknown"
    assert _grant("<Location /admin>\n  AuthType Basic\n  Require all granted\n  Satisfy any\n</Location>\n") == "all"


def test_require_naming_who_may_is_restricted():
    assert _grant("<Location /admin>\n  Require user @SYSTEM\n</Location>\n") == "restricted"
    assert _grant("<Location />\n  Require valid-user\n</Location>\n") == "restricted"


def test_satisfy_any_with_a_permissive_allow_is_open_not_restricted():
    # v0.56.0 (B-112, from the 19 December 2026 review) — Satisfy any grants
    # access when EITHER the auth OR the address rule is met; a Require that
    # names who may authenticate does not restrict the block when Allow from all
    # opens the address branch. BOB must not call this "restricted".
    block = ("<Location />\n  AuthType Basic\n  Require user @SYSTEM\n"
             "  Satisfy any\n  Order allow,deny\n  Allow from all\n</Location>\n")
    assert _grant(block) == "all"


def test_satisfy_any_without_a_clearly_open_address_is_unknown_not_restricted():
    # Satisfy any lifts the auth requirement, but the address branch here does
    # not plainly admit everyone: BOB cannot say it is restricted, so "unknown".
    block = ("<Location />\n  Require user @SYSTEM\n  Satisfy any\n"
             "  Order allow,deny\n  Allow from 10.0.0.0/8\n</Location>\n")
    assert _grant(block) == "unknown"


def test_satisfy_all_keeps_a_named_require_restricted():
    # the default (Satisfy all) needs both auth and address: still restricted.
    block = ("<Location />\n  Require user @SYSTEM\n  Satisfy all\n"
             "  Order allow,deny\n  Allow from all\n</Location>\n")
    assert _grant(block) == "restricted"


def test_classic_order_allow_deny_with_allow_all_is_open():
    assert _grant("<Location />\n  Order allow,deny\n  Allow from all\n</Location>\n") == "all"
    # a Deny all over the Allow all is no longer open to everyone
    assert _grant("<Location />\n  Order allow,deny\n  Allow all\n  Deny all\n</Location>\n") == "restricted"


def test_classic_order_allow_deny_without_allow_all_is_restricted():
    assert _grant("<Location />\n  Order allow,deny\n  Allow from 127.0.0.1\n</Location>\n") == "restricted"


def test_classic_order_allow_deny_allow_all_with_a_partial_deny_is_not_everyone():
    # v0.56.0 (review follow-up) — symmetric to the deny,allow case: an `Allow
    # all` with a partial `Deny` (a subnet) admits everyone but that subnet, so
    # the block is NOT "open to everyone" — BOB says "unknown", not "all".
    assert _grant("<Location />\n  Order allow,deny\n  Allow all\n  Deny from 10.0.0.0/8\n</Location>\n") == "unknown"


def test_satisfy_any_allow_all_with_a_partial_deny_is_not_everyone():
    # v0.56.0 (review follow-up) — under Satisfy any the address branch can open
    # the block on its own, but only when it plainly admits everyone; an `Allow
    # all` with a partial `Deny` does not, so BOB says "unknown", not "all".
    block = ("<Location />\n  AuthType Basic\n  Require user @SYSTEM\n  Satisfy any\n"
             "  Order allow,deny\n  Allow all\n  Deny from 10.0.0.0/8\n</Location>\n")
    assert _grant(block) == "unknown"


def test_classic_order_deny_allow_a_partial_deny_is_not_everyone():
    # v0.56.0 (C-02, then refined on the review's follow-up) — `Order deny,allow`
    # is allow-by-default, so a bare block (no Deny) admits everyone → "all". But
    # a Deny of one subnet carves that subnet out, so the block is NOT "open to
    # everyone": BOB says "unknown" rather than overstate it (it does not claim
    # "everyone" of a block that plainly excludes a range). Only a `Deny all` not
    # overridden by an `Allow all` closes it; an `Allow all` re-admits everyone.
    assert _grant("<Location />\n  Order deny,allow\n</Location>\n") == "all"
    assert _grant("<Location />\n  Order deny,allow\n  Deny from 10.0.0.0/8\n</Location>\n") == "unknown"
    assert _grant("<Location />\n  Order deny,allow\n  Deny all\n</Location>\n") == "restricted"
    # an Allow all beside a Deny all wins under deny,allow (allow evaluated last)
    assert _grant("<Location />\n  Order deny,allow\n  Deny all\n  Allow all\n</Location>\n") == "all"
    # an Allow all overrides even a partial Deny → everyone back in
    assert _grant("<Location />\n  Order deny,allow\n  Deny from 10.0.0.0/8\n  Allow all\n</Location>\n") == "all"


def test_an_authtype_without_satisfy_any_gates_an_open_address_to_unknown():
    # v0.56.0 (C-01) — a classic Allow-all block that also sets an AuthType, with
    # the default Satisfy (all), needs authentication on top of the address rule.
    # BOB does not model whether cupsd enforces the scheme without a Require, so
    # it says "unknown" — neither a false "open to all" nor a false "restricted".
    block = "<Location />\n  AuthType Basic\n  Order allow,deny\n  Allow from all\n</Location>\n"
    assert _grant(block) == "unknown"


def test_a_limit_scope_is_left_unknown_not_judged_as_the_locations_grant():
    # the per-operation scope of <Limit> is not resolved: never read as "all"
    block = ("<Location /admin>\n  <Limit GET POST>\n    Require all granted\n  </Limit>\n</Location>\n")
    assert _grant(block) == "unknown"


def test_a_location_with_no_own_access_directive_is_unknown():
    assert _grant("<Location />\n  AuthType Default\n</Location>\n") == "unknown"


def test_the_authtype_of_the_block_is_read():
    # the authtype is carried on the Location; with AuthType Default on top of
    # Require all granted under the default Satisfy (all), the grant is "unknown"
    # (BOB does not claim "no authentication" when a scheme is set — see
    # test_require_all_granted_with_an_authtype_is_unknown_not_open).
    locs = K.locations("<Location /admin>\n  AuthType Default\n  Require all granted\n</Location>\n")
    assert locs[0].authtype == "Default" and locs[0].grant == "unknown"


def test_several_locations_are_each_read_on_their_own():
    text = ("<Location />\n  Order deny,allow\n</Location>\n"
            "<Location /admin>\n  Require user @SYSTEM\n</Location>\n")
    assert [(l.path, l.grant) for l in K.locations(text)] == [("/", "all"), ("/admin", "restricted")]
