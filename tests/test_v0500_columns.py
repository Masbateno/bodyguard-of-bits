"""v0.50.0 — every list in columns, each value in the colour of the audit's
verdict on it (asked by the user, 10 December 2026, on the assisted edit of
sshd_config: "this file: … · applied: … · default: …" followed the length of
the value before it; "il faut que la logique s'applique partout").

bob/_columns.py lays rows out; config_files.verdict gives a value's tone.
No host is read: findings, keys and files are built here."""

from __future__ import annotations

import re
from dataclasses import dataclass

import pytest

from bob import _columns as COL
from bob import _names
from bob import config_files as C
from bob import i18n
from bob.scoring import FindingLevel


@pytest.fixture
def en():
    before = i18n.current_lang()
    i18n.init("en")
    yield i18n.t
    i18n.init(before)


@pytest.fixture
def fr():
    before = i18n.current_lang()
    i18n.init("fr")
    yield i18n.t
    i18n.init(before)


@dataclass
class Hit:
    key: str
    level: FindingLevel
    message: str = ""


def _at(line: str, word: str) -> int:
    return _names.plain(line).index(word)


# -- the layout ----------------------------------------------------------------

def _rows():
    return [COL.Row("   1  PermitRootLogin", (COL.Cell("this file:", "—"), COL.Cell("applied:", "without-password"),
                                               COL.Cell("default:", "without-password"))),
            COL.Row("   7  KbdInteractiveAuthentication", (COL.Cell("this file:", "no"), COL.Cell("applied:", "no"),
                                                            COL.Cell("default:", "yes"))),
            COL.Row("  20  Port", (COL.Cell("this file:", "—"), COL.Cell("applied:", "22"),
                                   COL.Cell("default:", "22")), "→ 2222")]


def test_each_field_starts_in_one_column_whatever_the_length_before_it():
    lines = COL.lay_out(_rows())
    for word in ("this file:", "applied:", "default:"):
        assert len({_at(x, word) for x in lines}) == 1, word
    # The head padded to the longest name, two spaces after it.
    assert _at(lines[0], "this file:") == len("   7  KbdInteractiveAuthentication") + 2
    # The tail after the last column, its column too.
    assert _at(lines[2], "→ 2222") == _at(lines[0], "default:") + len("default: without-password") + 2


def test_a_value_longer_than_its_column_takes_a_line_of_its_own_the_rest_below_in_its_column():
    rows = _rows() + [COL.Row("   2  AllowUsers", (COL.Cell("this file:", "—"),
                                                   COL.Cell("applied:", "ann ben cat dan eve fay gil hal"),
                                                   COL.Cell("default:", "—")), "→ removed")]
    lines = COL.lay_out(rows)
    first, below = lines[3].split("\n")
    assert first.endswith("applied: ann ben cat dan eve fay gil hal")
    assert below.index("default:") == _at(lines[0], "default:")
    # The long value did not widen the column for the others.
    assert _at(lines[0], "default:") == _at(lines[0], "applied:") + len("applied: without-password") + 3


def test_the_padding_stays_outside_the_colour_and_is_measured_without_the_marks():
    rows = _rows()
    rows[1] = COL.Row(rows[1].head, (COL.Cell("this file:", "no", "neutral"), COL.Cell("applied:", "no", "neutral"),
                                     COL.Cell("default:", "yes")))
    lines = COL.lay_out(rows)
    assert _names.tone("no", "neutral") + " " in lines[1]
    assert _at(lines[1], "default:") == _at(lines[0], "default:")


def test_a_column_no_row_fills_is_left_out_and_a_gap_keeps_the_columns_after_it():
    rows = [COL.Row("   2  HostName", (COL.Cell("this file:", "—"), None, COL.Cell("default:", "x")))]
    assert COL.lay_out(rows) == ["   2  HostName  this file: — · default: x"]
    rows.append(COL.Row("   3  User", (COL.Cell("this file:", "ann"), COL.Cell("applied:", "ann"),
                                       COL.Cell("default:", "ann"))))
    lines = COL.lay_out(rows)
    assert _at(lines[0], "default:") == _at(lines[1], "default:")
    assert "applied" not in lines[0]


def test_laid_lines_up_fields_across_groups_and_keeps_the_other_rows():
    rows = [("  Group A", "title"), COL.Row("   1  A", (COL.Cell("x:", "1"),)), ("", "body"),
            ("  Group B", "title"), COL.Row("   2  Longer", (COL.Cell("x:", "2"),))]
    laid = COL.laid(rows)
    assert laid[0] == ("  Group A", "title") and laid[3] == ("  Group B", "title")
    assert _at(laid[1][0], "x:") == _at(laid[4][0], "x:")


def test_table_pads_each_field_to_the_longest_of_its_column_never_the_last():
    lines = COL.table([[_names.mark("ann"), "ROLE", "end"], [_names.mark("christophe"), "Q", "x"]])
    assert [_at(lines[0], "ROLE"), _at(lines[1], "Q")] == [len("christophe") + 2] * 2
    assert _at(lines[0], "end") == _at(lines[1], "x")
    assert all(not x.endswith(" ") for x in lines)
    assert _names.mark("ann") + " " * 7 in lines[0]


# -- the verdict ---------------------------------------------------------------

def test_the_verdict_is_the_worst_finding_raised_on_the_setting():
    keys = ["ssh.permit_root_login"]
    assert C.verdict([Hit("ssh.permit_root_login", FindingLevel.ALERT)], keys) == "bad"
    # A finding whose key goes on from the setting's is about it.
    assert C.verdict([Hit("ssh.permit_root_login_restricted", FindingLevel.WARN)], keys) == "neutral"
    assert C.verdict([Hit("ssh.permit_root_login_restricted", FindingLevel.INFO)], keys) is None
    assert C.verdict([Hit("ssh.password_auth", FindingLevel.ALERT)], keys) == "good"
    assert C.verdict([Hit("ssh.permit_root_login_disabled", FindingLevel.OK)], keys) == "good"


def test_no_verdict_when_the_check_did_not_run_or_did_not_read():
    keys = ["samba.smb1_enabled"]
    assert C.verdict([], keys) is None and C.verdict(None, keys) is None
    assert C.verdict([Hit("samba.conf_unreadable", FindingLevel.INFO)], keys) is None
    assert C.verdict([Hit("samba.null_passwords_ok", FindingLevel.OK)], []) is None


def test_a_share_s_parameter_takes_only_the_findings_naming_that_share(en, monkeypatch):
    from bob import samba_knowledge as K
    from bob.tui import samba_knowledge as SK
    hits = [Hit("samba.guest_writable", FindingLevel.ALERT, en("samba.guest_writable", share="pub"))]
    monkeypatch.setattr(SK, "_findings", lambda t, s: hits)
    guest = [K.lookup("guest_ok")]
    assert SK.verdicts(en, guest, "pub") == {"guest_ok": "bad"}
    assert SK.verdicts(en, guest, "data") == {"guest_ok": "good"}
    assert SK.verdicts(en, guest, "global") == {"guest_ok": None}
    assert SK.verdicts(en, guest, None) == {"guest_ok": None}


def test_apt_runs_each_check_once_for_the_list(en, monkeypatch):
    from bob import apt_knowledge as K
    from bob.tui import apt_knowledge as AK
    runs = []
    monkeypatch.setattr(AK, "_findings", lambda t, s: runs.append(s.key) or [Hit("package_authenticity.ok",
                                                                                   FindingLevel.OK)])
    tones = AK.verdicts(en, K.settings())
    assert len(runs) == 2                     # package_authenticity, updates
    assert tones["allow_unauthenticated"] == "good"


# -- the rows that use them --------------------------------------------------

def test_an_sshd_field_colours_the_applied_value_the_file_s_when_applied_never_the_default(en):
    from bob import ssh_knowledge as K
    from bob.tui import ssh_assist as SA
    d = K.lookup("sshd", "X11Forwarding")
    found = [Hit("ssh.x11.forwarding.server", FindingLevel.WARN)]
    row = SA._field_row(en, 10, d, ["yes"], ["yes"], ["no"], SA._UNSET, 0, found)
    assert [c.tone for c in row.cells] == ["neutral", "neutral", None]
    row = SA._field_row(en, 10, d, ["no"], ["yes"], ["no"], SA._UNSET, 0, found)
    assert [c.tone for c in row.cells] == [None, "neutral", None]
    # Nothing set: "—" carries no verdict.
    row = SA._field_row(en, 10, d, [], [], ["no"], SA._UNSET, 0, found)
    assert [c.tone for c in row.cells] == [None, None, None]
    row = SA._field_row(en, 10, d, ["yes"], SA._UNMEASURED, ["no"], SA._UNSET, 0, found)
    assert [c.tone for c in row.cells] == [None, None, None]


def test_the_sshd_form_s_rows_line_up(en):
    from bob.tui import ssh_assist as SA
    rows, _picks = SA.server_rows(en, "X11Forwarding yes\nAllowUsers ann\n", {},
                                  {"x11forwarding": ["yes"], "allowusers": ["ann"]}, {"x11forwarding": ["no"]})
    fields = [x for x, k in rows if k == "body" and "this file:" in x]
    assert len(fields) > 10
    for word in ("this file:", "applied:"):
        assert len({_at(x, word) for x in fields}) == 1, word


def test_a_bash_field_is_never_coloured(en):
    from bob import bash_knowledge as K
    from bob.tui import bash_assist as BA
    row = BA.field_row(en, 1, K.settings()[0], "077", {}, BA._UNSET)
    assert all(c.tone is None for c in row.cells)


# -- the shared wrapper ------------------------------------------------------

def test_the_wrapper_honours_a_line_break_and_never_breaks_at_a_hyphen():
    from bob.tui import fixlog as _fl
    assert _fl._wrap([("  a\n     b", "body")], 80) == [("  a", "body"), ("     b", "body")]
    # "20auto-" would fit at the end of the first line: the path goes below whole.
    long = "  " + "x" * 10 + " /etc/apt/apt.conf.d/20auto-upgrades:1"
    pieces = [p for p, _k in _fl._wrap([(long, "body")], 50)]
    assert any(p.strip() == "/etc/apt/apt.conf.d/20auto-upgrades:1" for p in pieces), pieces


# -- elsewhere -----------------------------------------------------------------

def test_a_key_s_sheet_pads_its_labels_to_the_longest_in_french(fr):
    from bob.tui import ssh_keys as SK
    labels = [SK._label(fr, x) for x in SK._LABELS]
    assert len({len(x) for x in labels}) == 1
    assert len(labels[0]) == max(len(fr("ssh_keys_ui.label." + x)) for x in SK._LABELS)
    assert len(fr("ssh_keys_ui.label.passphrase")) > 14          # the fixed width it replaced


def test_the_explain_list_lines_up_titles_whatever_the_key_s_length(en, capsys):
    from bob import explain
    explain._print_explain_list(en)
    out = capsys.readouterr().out.splitlines()
    blocks, block = [], []
    for line in out:
        m = re.match(r"^(\s+)([a-z0-9_.]+\.[a-z0-9_.]+)(\s{2,})\S", line)
        if m:
            block.append(len(m.group(1)) + len(m.group(2)) + len(m.group(3)))
        elif block:
            blocks.append(block)
            block = []
    assert blocks and all(len(set(b)) == 1 for b in blocks)
    assert max(len(k) for k in explain.EXPLAIN_KEYS) > 40       # the fixed width it replaced


def test_the_configuration_files_list_lines_up_role_state_and_rights(en):
    from types import SimpleNamespace as NS
    from bob.tui import config as CF
    fs = [NS(path="/etc/ssh/sshd_config", role="main", kind="", tool="ssh", state="readable", owner="root",
             mode=0o600, via=None),
          NS(path="/etc/ssh/sshd_config.d/50-cloud-init.conf", role="include", kind="", tool="ssh",
             state="absent", owner="", mode=0, via=None),
          NS(path="/etc/ssh/ssh_config", role="client_include", kind="", tool="ssh", state="readable",
             owner="root", mode=0o644, via=None)]
    lines = [_names.plain(x) for x in CF._file_rows(en, fs)]
    states = [en("config_files.state." + f.state) for f in fs]
    roles = [en("config_files.role." + f.role) for f in fs]
    assert len({x.index(r) for x, r in zip(lines, roles, strict=True)}) == 1
    assert len({x.index(s, x.index(r) + len(r)) for x, s, r in zip(lines, states, roles, strict=True)}) == 1
    assert lines[0].index("root 600") == lines[2].index("root 644")


def test_each_team_attribute_s_meaning_starts_two_columns_after_the_longest(en):
    from bob import team
    from bob.tui import team as TT
    width = max(len(a) for a in team.ATTRIBUTES)
    for a in team.ATTRIBUTES:
        label = TT._attr_label(en, a)
        assert label[:width].rstrip() == a and label[width:width + 2] == "  " and label[width + 2] != " "
