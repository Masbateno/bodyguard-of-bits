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
