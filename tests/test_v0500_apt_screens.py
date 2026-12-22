"""v0.50.0 (B-078) — APT in bob --manage-config, key by key: its menu, the
settings with apt's values, a setting's panel, the assisted edit of BOB's
file, the sources and an entry's edit, the pins, and apt asked to read its
files again after every write (the former text back when it no longer does).

apt itself is replaced here: a fake ``apt-config dump`` gives what BOB's own
reading of the test's files gives, a fake ``indextargets`` the entries
switched on, the checks answer what each test says. The real apt runs in
tests/test_v0500_apt_knowledge.py and test_v0500_apt_assist.py.
"""

from __future__ import annotations

import pytest

from bob import apt_knowledge as K
from bob import config_files as C
from tests.test_v0450_config_screen import _english, editor, run, t  # noqa: F401 — the screen's fixtures
from tests.test_v0450_masters_screen import DOWN, ENTER, ESC


@pytest.fixture
def apt(tmp_path):
    return tmp_path / "apt"


@pytest.fixture(autouse=True)
def fake_apt(monkeypatch, tmp_path):
    root = tmp_path / "apt"
    for d in ("apt.conf.d", "sources.list.d", "preferences.d"):
        (root / d).mkdir(parents=True)
    for name, value in (("_APT_LIST", "sources.list"), ("_APT_PARTS", "sources.list.d"), ("_APT_PREFS", "preferences"),
                        ("_APT_PREFS_D", "preferences.d"), ("_APT_CONF", "apt.conf"), ("_APT_CONF_D", "apt.conf.d")):
        monkeypatch.setattr(C, name, root / value)
    monkeypatch.setattr(C.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(C, "validate", lambda f, text: (True, []))
    state = {"checks": [], "measured": 0}

    def measure():
        state["measured"] += 1
        lines, _u = K.file_lines(K._read_text)
        values, lists = {}, {}
        for s in K.settings():
            v = K.read_value(s, K.events(s, lines))
            if isinstance(v, list):
                lists[s.low] = v
            elif v is not None:
                values[s.low] = v
        return K.Measure(True, values=values, lists=lists)

    def read_entries():
        ents, _u = K.entries()
        return {e.id for e in ents if e.enabled}, []

    def check(kind):
        return state["checks"].pop(0) if state["checks"] else K.Start("ok", 0, [])
    monkeypatch.setattr(K, "measure", measure)
    monkeypatch.setattr(K, "read_entries", read_entries)
    monkeypatch.setattr(K, "policy", lambda: K.Policy(True))
    monkeypatch.setattr(K, "check", check)
    monkeypatch.setattr("bob.tui.apt_knowledge._findings", lambda t, s: [])
    return state


def flat(scr):
    return [" ".join(f.split()) for f in scr.frames]


def seen(scr, text):
    return any(text in f for f in flat(scr))


def test_apt_opens_a_menu_files_settings_sources_pins():
    scr = run("3", ESC, "q")
    menu = next(f for f in flat(scr) if "Pins" in f and "Sources" in f)
    assert "2 ⚙ Settings — 30 settings of apt.conf, as apt applies them" in menu
    assert "4 📌 Pins — each pin, and the priorities apt gives" in menu


def test_each_setting_with_apt_s_value_and_the_line_that_gives_it(apt):
    (apt / "apt.conf.d" / "20auto-upgrades").write_text('APT::Periodic::Unattended-Upgrade "1";\n')
    scr = run("3", "2", ESC, ESC, "q")
    page = next(f for f in flat(scr) if "asked of apt now" in f)
    # v0.50.0 — in columns, the test's long path wraps: read without the breaks.
    assert f"APT::Periodic::Unattended-Upgrade1←{apt}/apt.conf.d/20auto-upgrades:1" in "".join(page.split())
    assert "Unattended-Upgrade::Automatic-Reboot not set" in page


def test_a_setting_s_panel_doc_then_measured(apt):
    (apt / "apt.conf.d" / "10a").write_text('APT::Install-Recommends "true";\n')
    (apt / "apt.conf.d" / "20b").write_text('APT::Install-Recommends "false";\n')
    # The 21st row: APT::Install-Recommends (first of "What gets installed").
    scr = run("3", "2", *([DOWN] * 20), ENTER, ESC, ESC, ESC, "q")
    panel = " ".join(f for f in flat(scr) if "General knowledge — apt's manuals" in f)
    assert "APT::Install-Recommends — What gets installed" in panel
    assert "Default: true (apt.conf(5))." in panel
    assert f"{apt}/apt.conf.d/20b:1 APT::Install-Recommends \"false\"; the last to set it: gives the value" in panel
    assert f"without effect: {apt}/apt.conf.d/20b:1, read after it, sets it again" in panel
    assert panel.index("General knowledge") < panel.index("What apt applies on this host")


def test_the_assisted_edit_makes_bob_s_file_then_asks_apt_again(apt):
    # a, Enter on the first field (APT::Get::AllowUnauthenticated), false, w, y.
    scr = run("3", "2", "a", ENTER, "G", ENTER, "w", "y", ESC, ESC, ESC, "q")
    bob = apt / "apt.conf.d" / "99bob"
    assert bob.read_text().endswith('APT::Get::AllowUnauthenticated "false";\n')
    assert oct(bob.stat().st_mode & 0o777) == "0o644"
    review = next(f for f in flat(scr) if "What BOB will write in" in f)
    assert '+APT::Get::AllowUnauthenticated "false";' in review
    assert "apt is asked to read its files again" in review
    after = next(f for f in flat(scr) if "Asked of apt again" in f)
    assert "APT::Get::AllowUnauthenticated: asked false — apt now false" in after


def test_a_value_read_after_bob_s_file_is_said_before_the_write(apt):
    (apt / "apt.conf").write_text('APT::Get::AllowUnauthenticated "true";\n')
    scr = run("3", "2", "a", ENTER, "G", ENTER, "w", ESC, ESC, "y", ESC, ESC, "q")
    assert seen(scr, f"{apt}/apt.conf:1, read after BOB's file, sets it again — apt keeps the last value")
    assert not (apt / "apt.conf.d" / "99bob").exists()


def test_a_value_apt_refuses_is_said_and_never_kept(apt):
    # A value still typed (an interval: a number of days, 0 or always).
    scr = run("3", "2", "a", *([DOWN] * 8), ENTER, *"maybe", ENTER, ESC, ESC, ESC, "q")
    assert seen(scr, "APT::Periodic::Update-Package-Lists: maybe is not a number of days, 0 or always.")
    assert not (apt / "apt.conf.d" / "99bob").exists()


def test_a_boolean_is_chosen_true_or_false_never_typed(apt):
    # v0.50.0 (asked by the user, 11 December 2026) — a closed set in a list;
    # Esc chooses nothing and nothing is made.
    scr = run("3", "2", "a", ENTER, ESC, ESC, ESC, ESC, "q")
    assert seen(scr, "APT::Get::AllowUnauthenticated: the values it takes")
    assert seen(scr, "1 true") and seen(scr, "2 false")
    assert not (apt / "apt.conf.d" / "99bob").exists()


def test_apt_no_longer_reading_its_files_gives_the_former_text_back(apt, fake_apt):
    # Before the write the three checks pass; after it, the configuration fails.
    fake_apt["checks"] = [K.Start("ok"), K.Start("ok"), K.Start("ok"),
                          K.Start("failed", 100, ["E: Syntax error 99bob:2"]), K.Start("ok"), K.Start("ok")]
    scr = run("3", "2", "a", ENTER, "G", ENTER, "w", "y", ESC, ESC, ESC, "q")
    assert not (apt / "apt.conf.d" / "99bob").exists()
    broken = next(f for f in flat(scr) if "apt no longer reads its files" in f)
    assert "Its configuration (apt-config dump): it ended with code 100. apt said:" in broken
    assert "E: Syntax error 99bob:2" in broken


def test_the_sources_each_entry_and_what_switches_its_check_off(apt):
    (apt / "sources.list").write_text("deb http://example.invalid/a stable main\n"
                                      "deb [trusted=yes] http://example.invalid/b stable main\n"
                                      "# deb http://example.invalid/c stable main\n")
    scr = run("3", "3", ESC, ESC, "q")
    page = next(f for f in flat(scr) if "Each entry of the sources" in f)
    assert f"✔ {apt}/sources.list:1 deb http://example.invalid/a stable main" in page
    assert "⚠ trusted=yes: the signature check of this source is switched off." in page
    assert f"· {apt}/sources.list:3" in page


def test_an_entry_switched_off_then_its_trusted_taken_out(apt):
    src = apt / "sources.list"
    src.write_text("deb http://example.invalid/a stable main\ndeb [trusted=yes] http://example.invalid/b stable main\n")
    run("3", "3", "a", ENTER, "w", "y", ESC, ESC, ESC, "q")
    assert src.read_text().splitlines()[0] == "# deb http://example.invalid/a stable main"
    # The second entry: down to it, a, down to "Take out trusted=yes", Enter, w, y.
    run("3", "3", DOWN, "a", DOWN, ENTER, "w", "y", ESC, ESC, ESC, "q")
    assert src.read_text().splitlines()[1] == "deb http://example.invalid/b stable main"


def test_a_pin_added_to_bob_s_file_read_first_in_its_folder(apt):
    # /etc/apt/preferences is read before preferences.d/00bob: said; nosnap.pref
    # is read after it (by name), so BOB's pin wins there: not said.
    (apt / "preferences").write_text("Package: snapd\nPin: release a=*\nPin-Priority: -10\n")
    (apt / "preferences.d" / "nosnap.pref").write_text("Package: snapd\nPin: release a=*\nPin-Priority: -20\n")
    scr = run("3", "4", "n", "snapd", ENTER, "*", ENTER, "100", ENTER, "y", ESC, ESC, ESC, "q")
    bob = apt / "preferences.d" / "00bob"
    assert bob.read_text().endswith("Package: snapd\nPin: release a=*\nPin-Priority: 100\n")
    assert seen(scr, f"{apt}/preferences:1, read before BOB's file, pins the same packages")
    assert not seen(scr, "nosnap.pref:1, read before BOB's file")



def test_a_package_star_pin_says_the_pins_that_name_packages_wherever_read(apt):
    # v0.50.0 — measured (apt 2.8.4 and 3.0.4, 11 December 2026, after the
    # external review of the changelog): a pin that names packages wins over
    # every Package: * pin, wherever either is read (apt-pkg/policy.cc: a
    # version's named pin is taken before any index priority). zz.pref is
    # read after BOB's 00bob, and still wins.
    (apt / "preferences.d" / "zz.pref").write_text("Package: snapd\nPin: release a=*\nPin-Priority: -10\n")
    scr = run("3", "4", "n", "*", ENTER, "*", ENTER, "100", ENTER, "y", ESC, ESC, ESC, "q")
    assert (apt / "preferences.d" / "00bob").read_text().endswith("Package: *\nPin: release a=*\nPin-Priority: 100\n")
    assert seen(scr, f"{apt}/preferences.d/zz.pref:1 names snapd (priority -10): for them it wins over a Package: * pin")
    # Read after BOB's file: never said "read before".
    assert not seen(scr, "zz.pref:1, read before BOB's file")

def test_a_pin_not_bob_s_is_changed_with_e_only(apt):
    (apt / "preferences.d" / "nosnap.pref").write_text("Package: snapd\nPin: release a=*\nPin-Priority: -10\n")
    scr = run("3", "4", "c", ESC, ESC, "q")
    assert seen(scr, "Only the pins of BOB's file")
    assert (apt / "preferences.d" / "nosnap.pref").read_text().endswith("Pin-Priority: -10\n")


def test_i_in_a_sources_file_opens_the_entry_of_the_line(apt):
    (apt / "sources.list").write_text("# a comment\ndeb [trusted=yes] http://example.invalid/b stable main\n")
    scr = run("3", "1", ENTER, "i", ENTER, ESC, ESC, ESC, ESC, ESC, "q")     # v0.50.0: the one line offered
    panel = " ".join(f for f in flat(scr) if "Its options" in f)
    assert "trusted=yes — yes: apt reads this source without checking its signature." in panel
    assert "apt reads this entry" in panel


def test_signed_by_is_chosen_among_the_keyrings(apt, tmp_path, monkeypatch):
    # v0.50.0 (asked by the user, 11 December 2026) — the keyrings of the
    # folders sources.list(5) recommends, the current one said; "Another
    # path…" last. Here the folders are the test's own.
    from bob import apt_assist as AA
    mine, theirs = tmp_path / "kr-etc", tmp_path / "kr-share"
    mine.mkdir()
    theirs.mkdir()
    (mine / "example.gpg").write_text("x")
    (theirs / "debian.gpg").write_text("x")
    monkeypatch.setattr(AA, "KEYRING_DIRS", (str(mine), str(theirs)))
    (apt / "sources.list").write_text(f"deb [signed-by={theirs}/debian.gpg] http://example.invalid/b stable main\n")
    scr = run("3", "1", ENTER, "a", ENTER, DOWN, ENTER, "g", ENTER, ESC, ESC, ESC, ESC, ESC, "q")
    listing = next(f for f in flat(scr) if "signed-by: the keyrings of" in f)
    assert f"1 {mine}/example.gpg" in listing and f"2 {theirs}/debian.gpg (current)" in listing
    assert "Another path…" in listing
    # The entry's form, after the choice, names it (nothing written yet).
    assert any(f"{mine}/example.gpg" in f and "the keyrings of" not in f for f in flat(scr))
    assert f"signed-by={theirs}/debian.gpg" in (apt / "sources.list").read_text()


def test_e_on_an_apt_file_asks_apt_again_too(apt, fake_apt, editor):
    conf = apt / "apt.conf.d" / "10a"
    conf.write_text('APT::Install-Recommends "true";\n')
    editor('APT::Install-Recommends "false"\\n')
    fake_apt["checks"] = [K.Start("ok"), K.Start("ok"), K.Start("ok"),
                          K.Start("failed", 100, ["E: boom"]), K.Start("ok"), K.Start("ok")]
    # The files: sources.list (absent), 00bob, 10a, 99bob — 10a is the third.
    scr = run("3", "1", DOWN, DOWN, "e", ESC, ESC, ESC, "q")
    assert conf.read_text() == 'APT::Install-Recommends "true";\n'
    assert seen(scr, "E: boom")


def test_root_gives_an_apt_file_back_and_never_an_ssh_file_through_it(apt, monkeypatch):
    monkeypatch.setattr(C, "_LAST_WRITE", {})
    monkeypatch.setattr(C, "_CREATED", set())
    conf = apt / "apt.conf.d" / "10a"
    conf.write_text('APT::Install-Recommends "true";\n')
    f = next(g for g in C.files("sources") if g.path == conf)

    def editor(argv):
        with open(argv[-1], "w") as fh:
            fh.write('APT::Install-Recommends "false";\n')
        return 0
    assert C.edit(f, t, run_editor=editor).kind == "written"
    assert C.give_back_written("sources", str(conf)) == "done"
    assert conf.read_text() == 'APT::Install-Recommends "true";\n'
    C._LAST_WRITE["/etc/ssh/sshd_config"] = ("ssh", b"x", "d")
    with pytest.raises(ValueError):
        C.give_back_written("ssh", "/etc/ssh/sshd_config")


def test_new_words_from_apt_ask_before_the_change_is_kept(apt, fake_apt):
    fake_apt["checks"] = [K.Start("ok"), K.Start("ok"), K.Start("ok"),
                          K.Start("ok", 0, ["W: something new"]), K.Start("ok"), K.Start("ok")]
    scr = run("3", "2", "a", ENTER, "G", ENTER, "w", "y", "n", ESC, ESC, "q")
    assert seen(scr, "W: something new") and seen(scr, "Keep this change? (n gives the former text back)")
    assert not (apt / "apt.conf.d" / "99bob").exists()


def test_an_entry_moved_since_the_list_is_never_changed(apt, monkeypatch):
    src = apt / "sources.list"
    src.write_text("deb http://example.invalid/z stable main\ndeb http://example.invalid/a stable main\n")
    stale = K.parse_list(str(src), "deb http://example.invalid/a stable main\n")
    monkeypatch.setattr(K, "entries", lambda text_of=None: (stale, []))
    scr = run("3", "3", "a", ESC, ESC, "q")
    assert seen(scr, f"{src} changed") or seen(scr, "changed since")
    assert src.read_text().startswith("deb http://example.invalid/z stable main\n")


def test_a_proxy_s_account_and_password_are_hidden():
    from bob.tui import apt_knowledge as AK
    assert AK.shown(t, K.lookup("Acquire::http::Proxy"), "http://ann:secret@proxy.invalid:3128") \
        == "http://•••@proxy.invalid:3128"


def test_a_source_drop_in_is_deleted_from_the_entries_screen(apt, monkeypatch):
    # v0.58.0 (user, 21 December 2026) — the entries view (📦 Sources) offers the
    # same delete as the files screen: the distinct drop-in files, a copy kept,
    # never the main /etc/apt/sources.list.
    monkeypatch.setattr(C, "_require_caller_full_sudo", lambda: None)
    (apt / "sources.list").write_text("deb http://example.invalid/a stable main\n")
    drop = apt / "sources.list.d" / "extra.sources"
    drop.write_text("Types: deb\nURIs: http://example.invalid/b\nSuites: stable\nComponents: main\n")
    # 3 → apt, 3 → sources (entries), d → delete, Space marks the drop-in, Enter takes, y confirms.
    scr = run("3", "3", "d", " ", ENTER, "y", ESC, ESC, "q")
    assert not drop.exists()
    assert (apt / "sources.list").exists()          # the main list is never offered
    assert seen(scr, "configuration file")          # the status names what happened
