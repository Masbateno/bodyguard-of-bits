"""v0.50.0 (B-079) — Samba in bob --manage-config, key by key: its menu, the
parameters of [global] with Samba's values, a parameter's panel, the
assisted edit in smb.conf, the shares (a new one, one removed), and testparm
asked to load the files again after every write (the former text back when
it no longer does), then the reload proposed.

testparm is replaced here: its answer is built from BOB's own reading of the
test's smb.conf (each section's value, a share's own else [global]'s as it
stood when the share was declared), the checks answer what each test says.
The real testparm runs in tests/test_v0500_samba_knowledge.py and
test_v0500_samba_assist.py.
"""

from __future__ import annotations

import pytest

from bob import config_files as C
from bob import samba_knowledge as K
from tests.test_v0450_config_screen import _english, editor, run, t  # noqa: F401 — the screen's fixtures
from tests.test_v0450_masters_screen import DOWN, ENTER, ESC

#: What testparm 4.19.5 prints for a parameter no line sets.
DEFAULTS = {"server min protocol": "SMB2_02", "client min protocol": "SMB2_02", "server signing": "default",
            "server smb encrypt": "default", "ntlm auth": "ntlmv2-only", "lanman auth": "No",
            "null passwords": "No", "restrict anonymous": "0", "map to guest": "Never", "guest account": "nobody",
            "usershare allow guests": "No", "guest ok": "No", "guest only": "No", "interfaces": "",
            "bind interfaces only": "No", "hosts allow": "", "hosts deny": "", "path": "", "comment": "",
            "browseable": "Yes", "read only": "Yes", "valid users": "", "invalid users": "", "write list": "",
            "force user": "", "force group": "", "create mask": "0744", "directory mask": "0755"}


def shown(x, v: str) -> str:
    """A value as testparm prints it: a boolean Yes or No."""
    b = K.as_bool(v) if x.type == "bool" else None
    return v if b is None else ("Yes" if b else "No")


def fake_measure(main: str) -> K.Measure:
    r = K.read(main)
    glob = {K.norm(n): v for n, v in DEFAULTS.items()}
    for x in K.settings():
        v = K.read_value(x, K.events(x, r, "global"))
        if v is not None:
            glob[x.low] = shown(x, v)
    sections, order = {"global": glob}, ["global"]
    for sec in r.declared:
        if sec == "global":
            continue
        own = {}
        for x in K.settings():
            if x.scope != "share":
                continue
            v = shown(x, K.read_value(x, K.events(x, r, sec)) or K.read_value(x, K.inherited(x, r, sec))
                      or DEFAULTS[x.name])
            if v != glob[x.low]:
                own[x.low] = v
        sections[sec] = own
        order.append(r.shown[sec])
    return K.Measure(True, "", [], sections, order)


@pytest.fixture
def smb(tmp_path):
    return tmp_path / "etc" / "samba" / "smb.conf"


@pytest.fixture(autouse=True)
def fake_testparm(monkeypatch, smb):
    smb.parent.mkdir(parents=True)
    smb.write_text("[global]\n   workgroup = WG\n\n[pub]\n   path = /srv/pub\n   guest ok = yes\n   read only = no\n")
    monkeypatch.setattr(C, "_SMB_CONF", smb)
    monkeypatch.setattr(C.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(C, "validate", lambda f, text: (True, []))
    state = {"checks": [], "reloads": []}
    monkeypatch.setattr(K, "measure", fake_measure)
    monkeypatch.setattr(K, "check", lambda main: state["checks"].pop(0) if state["checks"] else K.Start("ok", 0, []))
    monkeypatch.setattr(C, "_LAST_WRITE", {})
    # The audit's findings (panel and colours): never the host's Samba.
    monkeypatch.setattr(C, "findings", lambda tool, t: [])
    monkeypatch.setattr(C, "_CREATED", set())
    return state


def flat(scr):
    return [" ".join(f.split()) for f in scr.frames]


def seen(scr, text):
    return any(text in f for f in flat(scr))


def test_samba_opens_a_menu_files_global_shares():
    scr = run("4", ESC, "q")
    menu = next(f for f in flat(scr) if "Shares" in f and "[global] parameters" in f)
    assert "2 ⚙ [global] parameters — 28 parameters, as Samba applies them" in menu
    assert "3 🗂 Shares — each share, who enters it and what it serves" in menu


def test_each_global_parameter_with_samba_s_value_and_its_line(smb):
    smb.write_text("[global]\n   server signing = mandatory\n")
    scr = run("4", "2", ESC, ESC, "q")
    page = next(f for f in flat(scr) if "asked of testparm now" in f)
    assert f"server signing mandatory ← {smb}:2" in page
    assert "map to guest Never · Samba's default" in page


def test_a_parameter_s_panel_doc_then_measured(smb):
    smb.write_text("[global]\n   map to guest = Bad Password\n   map to guest = Bad User\n")
    # map to guest: the first row of "Guests" (after 4 protocol, 4 logon rows).
    scr = run("4", "2", *([DOWN] * 8), ENTER, ESC, ESC, ESC, "q")
    panel = " ".join(f for f in flat(scr) if "General knowledge — smb.conf(5)" in f)
    assert "map to guest — [global] — Guests" in panel
    assert f"{smb}:3 map to guest = Bad User the last to set it: gives the value" in panel
    assert f"without effect: {smb}:3, read after it, sets it again" in panel
    assert panel.index("General knowledge") < panel.index("What Samba applies on this host")


def test_a_share_s_value_comes_from_global_when_it_sets_none(smb):
    smb.write_text("[global]\n   create mask = 0700\n[pub]\n   path = /srv/pub\n")
    scr = run("4", "3", ENTER, ESC, ESC, ESC, "q")
    page = next(f for f in flat(scr) if "its own value, else [global]'s" in f)
    assert f"create mask 0700 ← [global] {smb}:2" in page
    assert "browseable Yes · as [global]" in page
    assert "server signing" not in page                      # a global parameter is never a share's


def test_the_assisted_edit_writes_smb_conf_then_asks_testparm_again(smb):
    # a, Enter on the first field (server min protocol), SMB3, w, y.
    scr = run("4", "2", "a", ENTER, DOWN, DOWN, DOWN, ENTER, "w", "y", ESC, ESC, ESC, "q")
    assert smb.read_text().startswith("[global]\n   workgroup = WG\n   server min protocol = SMB3\n\n[pub]")
    review = next(f for f in flat(scr) if "What BOB will write in" in f)
    assert "+ server min protocol = SMB3" in review
    assert "[global] server min protocol: SMB2_02 → SMB3" in review
    assert "testparm reads the files again" in review
    after = next(f for f in flat(scr) if "Asked of testparm again" in f)
    assert "server min protocol: asked SMB3 — Samba now SMB3" in after


def test_a_share_parameter_in_global_lists_each_share_it_changes(smb):
    smb.write_text("[global]\n   workgroup = WG\n[a]\n   path = /a\n[b]\n   path = /b\n   guest ok = no\n")
    # guest ok: the 12th row (4 protocol, 4 logons, then the 4th of "Guests").
    scr = run("4", "2", "a", *([DOWN] * 11), ENTER, "g", ENTER, "w", ESC, ESC, "y", ESC, ESC, "q")
    review = next(f for f in flat(scr) if "What Samba will apply differently" in f)
    assert "[global] guest ok: No → Yes" in review and "[a] guest ok: No → Yes" in review
    assert "[b] guest ok" not in review
    assert smb.read_text().count("guest ok") == 1             # Esc at the review: nothing written


def test_a_choice_is_taken_among_its_values_never_typed(smb):
    # v0.50.0 (asked by the user, 11 December 2026) — Esc chooses nothing.
    before = smb.read_text()
    scr = run("4", "2", "a", ENTER, ESC, ESC, ESC, ESC, "q")
    assert seen(scr, "server min protocol: the values it takes") and seen(scr, "4 SMB3")
    assert smb.read_text() == before


def test_testparm_no_longer_loading_the_files_gives_the_former_text_back(smb, fake_testparm):
    before = smb.read_text()
    fake_testparm["checks"] = [K.Start("ok", 0), K.Start("failed", 1, ["Error loading services."])]
    scr = run("4", "2", "a", ENTER, DOWN, DOWN, DOWN, ENTER, "w", "y", ESC, ESC, ESC, "q")
    assert smb.read_text() == before
    broken = next(f for f in flat(scr) if "testparm no longer loads the files" in f)
    assert "it ended with code 1" in broken and "Error loading services." in broken
    assert seen(scr, f"The former text of {smb} is back.")


def test_new_words_from_testparm_ask_before_the_change_is_kept(smb, fake_testparm):
    before = smb.read_text()
    fake_testparm["checks"] = [K.Start("ok", 0), K.Start("ok", 0, ["Ignoring unknown parameter \"x\""])]
    scr = run("4", "2", "a", ENTER, DOWN, DOWN, DOWN, ENTER, "w", "y", "n", ESC, ESC, "q")
    assert seen(scr, "Ignoring unknown parameter") and seen(scr, "Keep this change? (n gives the former text back)")
    assert smb.read_text() == before


def test_not_loaded_before_nor_after_is_said_not_checked(smb, fake_testparm):
    fake_testparm["checks"] = [K.Start("failed", 1), K.Start("failed", 1)]
    scr = run("4", "2", "a", ENTER, DOWN, DOWN, DOWN, ENTER, "w", "y", ESC, ESC, ESC, "q")
    assert "server min protocol = SMB3" in smb.read_text()
    assert seen(scr, "before the write as after: not checked")


def test_the_reload_is_proposed_after_the_write_and_run_only_on_y(smb, monkeypatch):
    monkeypatch.setattr(C, "reload_command", lambda tool: (["systemctl", "reload", "smbd.service"], ""))
    reloaded = []
    monkeypatch.setattr(C, "run_reload", lambda tool, command, say=None: reloaded.append(command) or (0, ""))
    before = smb.read_text()
    run("4", "2", "a", ENTER, DOWN, DOWN, DOWN, ENTER, "w", "y", ESC, "n", ESC, ESC, "q")
    assert reloaded == [] and "SMB3" in smb.read_text()
    smb.write_text(before)
    run("4", "2", "a", ENTER, DOWN, DOWN, DOWN, ENTER, "w", "y", ESC, "y", ESC, ESC, "q")
    assert reloaded == [["systemctl", "reload", "smbd.service"]]


def test_the_shares_who_enters_and_writes(smb):
    smb.write_text("[global]\n[pub]\n   path = /srv/pub\n   guest ok = yes\n   writeable = yes\n"
                   "[team]\n   path = /srv/team\n   valid users = @staff\n")
    scr = run("4", "3", ESC, ESC, "q")
    page = next(f for f in flat(scr) if "Each share Samba loads" in f)
    assert "1 [pub] /srv/pub ⚠ guests enter and write" in page
    assert "2 [team] /srv/team accounts, read only allowed: @staff" in page
    assert f"declared: {smb}:2" in page


def test_a_new_share_written_at_the_end(smb, tmp_path):
    folder = tmp_path / "data"
    folder.mkdir()
    scr = run("4", "3", "n", "data", ENTER, str(folder), ENTER, "w", "y", ESC, ESC, ESC, "q")
    assert smb.read_text().endswith(f"\n\n[data]\n   path = {folder}\n   read only = yes\n")
    review = next(f for f in flat(scr) if "What BOB will write in" in f)
    assert "[data]: new share" in review


def test_a_new_share_s_folder_that_does_not_exist_is_said(smb, tmp_path):
    scr = run("4", "3", "n", "data", ENTER, str(tmp_path / "nope"), ENTER, "w", ESC, ESC, "y", ESC, ESC, "q")
    assert seen(scr, "does not exist: Samba will refuse the connections to this share")
    assert "[data]" not in smb.read_text()


def test_a_share_name_taken_is_refused(smb):
    before = smb.read_text()
    scr = run("4", "3", "n", "PUB", ENTER, ESC, ESC, "q")
    assert seen(scr, "PUB: a section of that name already exists.")
    assert smb.read_text() == before


def test_a_share_removed_after_the_review(smb):
    scr = run("4", "3", "d", "y", ESC, ESC, "q")
    assert smb.read_text() == "[global]\n   workgroup = WG\n"
    assert seen(scr, "[pub]: share removed")


def test_a_share_with_lines_in_an_include_is_not_removed_here(smb, tmp_path):
    inc = tmp_path / "inc.conf"
    inc.write_text("[pub]\n   comment = x\n")
    smb.write_text(f"[global]\n[pub]\n   path = /srv/pub\ninclude = {inc}\n")
    scr = run("4", "3", "d", ESC, ESC, "q")
    assert seen(scr, f"has lines in another file ({inc}:2): not removed here")
    assert "[pub]" in smb.read_text()


def test_i_in_smb_conf_opens_the_parameter_of_the_line(smb):
    scr = run("4", "1", ENTER, "i", DOWN, DOWN, DOWN, DOWN, ENTER, ESC, ESC, ESC, ESC, ESC, "q")     # line 6
    panel = " ".join(f for f in flat(scr) if "General knowledge — smb.conf(5)" in f)
    assert "guest ok — [pub] — Guests" in panel and f"▶ {smb}:6 guest ok = yes" in panel


def test_i_on_a_global_parameter_in_a_share_says_samba_ignores_it(smb):
    smb.write_text("[global]\n[pub]\n   path = /srv\n   server signing = required\n")
    scr = run("4", "1", ENTER, "i", DOWN, DOWN, DOWN, ENTER, ESC, ESC, ESC, ESC, ESC, "q")     # line 4
    assert seen(scr, "A global parameter written in [pub]: Samba ignores it there")


def test_a_in_smb_conf_opens_the_form_of_the_line_s_section(smb):
    # Line 5 is in [pub]: its form; Enter on its first field (server smb encrypt).
    run("4", "1", ENTER, "a", DOWN, DOWN, DOWN, ENTER, ENTER, DOWN, DOWN, DOWN, ENTER, "w", "y", ESC, ESC, ESC, ESC, ESC, "q")
    assert smb.read_text().endswith("   read only = no\n   server smb encrypt = required\n")



def test_esc_on_a_s_form_comes_back_to_the_list_read_again(smb):
    # v0.50.0 (asked by the user, 11 December 2026: "il faut généraliser ce
    # comportement partout où c'est pertinent") — after the form, Esc is the
    # list of lines again, the file read anew: the line just written is there.
    scr = run("4", "1", ENTER, "a", DOWN, DOWN, DOWN, ENTER, ENTER, DOWN, DOWN, DOWN, ENTER, "w", "y", ESC, ESC, ESC, ESC, ESC, "q")
    lists = [f for f in flat(scr) if "The lines that say something" in f]
    assert "8 server smb encrypt = required" not in lists[0]
    # The last list: the line written, and what the form said beneath it.
    assert "8 server smb encrypt = required" in lists[-1] and "written, checked first" in lists[-1]


def test_e_on_smb_conf_asks_testparm_again_too(smb, fake_testparm, editor):
    before = smb.read_text()
    editor("[global]\\n   server signing = maybe\\n")
    fake_testparm["checks"] = [K.Start("ok", 0), K.Start("failed", 1, ["Error loading services."])]
    scr = run("4", "1", "e", ESC, ESC, ESC, "q")
    assert smb.read_text() == before
    assert seen(scr, "Error loading services.")


def test_root_gives_a_samba_file_back(smb):
    f = next(g for g in C.files("samba") if g.path == smb)

    def editor(argv):
        with open(argv[-1], "w") as fh:
            fh.write("[global]\n")
        return 0
    before = smb.read_text()
    assert C.edit(f, t, run_editor=editor).kind == "written"
    assert C.give_back_written("samba", str(smb)) == "done"
    assert smb.read_text() == before


def test_testparm_absent_is_said_above_the_list(monkeypatch):
    monkeypatch.setattr(K, "measure", lambda main: K.Measure(False, "absent"))
    scr = run("4", "2", ESC, ESC, "q")
    assert seen(scr, "Not measured: testparm is not installed on this host.")
