"""v0.45.0 — B-052: the team's notepads, their rights set by POSIX ACLs.

Asked by the user (23 November 2026); decided with the user (27-28 November
2026): one notepad open to the team's members, one per member, each member's
read and write rights towards the others set by ACLs that BOB itself sets
after a confirmation; the master creates them all at once; reading needs no
root, writing and rights go through sudo (the team journal is root's), the
editor runs as the calling account; edits and rights written to the team
journal, never the text; ``/var/lib/bob/notepads``.

Measured on the real Fedora 44 (28 November 2026, SELinux Enforcing, ext4):
the kernel applies the ACLs BOB sets (a member reads, a non-member is refused,
read-only refuses a write and BOB's edit), the editor ran under the caller's
uid, the inode and the ACL kept after an edit, the owner's ``chmod 600`` cut
the reader and was seen, a notepad replaced by a rename was seen, a member
removed lost access. Here the files are real, their ACLs real (an ordinary
account sets them on its own files); root and the accounts are seams.
"""

from __future__ import annotations

import errno
import os
from pathlib import Path

import pytest

from bob import i18n, journals, notepads as N, team
from bob.team import Declaration

ME = os.getuid()
_UIDS = {"master": 50001, "alice": 50002, "bob2": 50003, "carol": 50004}


@pytest.fixture(autouse=True)
def _english():
    before = i18n.current_lang()
    i18n.init("en")
    yield
    i18n.init(before)


@pytest.fixture
def pads(tmp_path, monkeypatch):
    """A notepads directory of our own, root played by this account."""
    d = tmp_path / "notepads"
    monkeypatch.setattr(N, "DIR", d)
    monkeypatch.setattr(N, "_ROOT_UID", ME)
    monkeypatch.setattr(N.os, "geteuid", lambda: 0)
    monkeypatch.setattr(N, "_ids", lambda name: (_UIDS[name], _UIDS[name]) if name in _UIDS else None)
    for name in ("chown", "fchown"):
        monkeypatch.setattr(N.os, name, lambda *a, **k: None)
    probe = tmp_path / "probe"
    probe.write_text("")
    try:
        os.setxattr(probe, N._XATTR, N.Acl(users={50009: 4}).encode())
    except OSError as exc:  # pragma: no cover — a file system without ACLs
        if exc.errno in (errno.ENOTSUP, errno.EOPNOTSUPP):
            pytest.skip("no POSIX ACLs on this file system")
        raise
    return d


@pytest.fixture
def decl():
    return Declaration(master="master", members={"alice": ["note"], "bob2": ["note"]})


class _Log:
    def __init__(self):
        self.events = []

    def __call__(self, kind, **data):
        self.events.append((kind, data))


# --- the ACL format -----------------------------------------------------------------------

def test_an_acl_encodes_as_the_kernel_reads_it():
    acl = N.Acl(user_obj=6, group_obj=0, other=0, users={50002: 6, 50003: 4})
    raw = acl.encode()
    assert raw[:4] == b"\x02\x00\x00\x00" and (len(raw) - 4) % 8 == 0
    back = N.decode(raw)
    assert back.users == {50002: 6, 50003: 4} and back.mask == 6 and back.other == 0


def test_a_minimal_acl_has_no_mask():
    assert N.decode(N.Acl(user_obj=6).encode()).mask is None


def test_not_an_acl_is_refused():
    with pytest.raises(ValueError):
        N.decode(b"\x01\x00\x00\x00")


# --- what the kernel lets an account do --------------------------------------------------

def test_the_owner_has_the_owner_class():
    assert N.effective(N.Acl(user_obj=6, mask=0, users={1: 6}), 10, set(), 10, 10) == 6


def test_a_named_user_is_cut_by_the_mask():
    """Measured: the owner's chmod 600 set the mask to ---, the reader lost access."""
    acl = N.Acl(users={50002: 6}, mask=0)
    assert N.effective(acl, 50002, set(), 10, 10) == 0
    acl.mask = 4
    assert N.effective(acl, 50002, set(), 10, 10) == 4


def test_the_owning_group_and_named_groups_are_masked_too():
    acl = N.Acl(group_obj=6, groups={77: 4}, mask=4)
    assert N.effective(acl, 9, {10}, 1, 10) == 4
    assert N.effective(acl, 9, {77}, 1, 10) == 4


def test_anyone_else_has_the_other_class():
    assert N.effective(N.Acl(other=4), 9, set(), 1, 10) == 4


# --- the setup ------------------------------------------------------------------------------

def test_the_plan_says_the_folder_the_teams_and_each_members(pads, decl):
    steps = N.plan(decl)
    assert [(s.what, s.name) for s in steps] == [
        ("dir", ""), ("create", "equipe"), ("create", "alice"), ("create", "bob2"), ("create", "master")]
    assert steps[1].command.startswith("setfacl --set u::rw-") and "o::---" in steps[1].command


def test_setup_makes_each_notepad_and_writes_each_to_the_journal(pads, decl):
    log = _Log()
    said = N.setup(decl, i18n.t, log)
    assert said[0].startswith("Created ") and len(said) == 5
    acl, has = N.read_acl(str(pads / "equipe.md"))
    assert has and acl.users == {50001: 6, 50002: 6, 50003: 6} and acl.other == 0 and acl.mask == 6
    member = os.stat(pads / "alice.md")
    assert member.st_mode & 0o777 == 0o600
    assert [d["notepad"] for _k, d in log.events] == ["equipe", "alice", "bob2", "master"]
    assert all(k == "notepad" and d["op"] == "create" for k, d in log.events)
    assert N.plan(decl) == []


def test_setup_needs_root(pads, decl, monkeypatch):
    monkeypatch.setattr(N.os, "geteuid", lambda: 1000)
    with pytest.raises(N.NotepadError) as err:
        N.setup(decl, i18n.t, _Log())
    assert err.value.key == "needs_root"


def test_a_folder_others_can_write_to_is_refused(pads, decl):
    N.setup(decl, i18n.t, _Log())
    os.chmod(pads, 0o777)
    with pytest.raises(N.NotepadError) as err:
        N.set_rights("alice", "bob2", N.R, decl, i18n.t, _Log())
    assert err.value.key == "dir_not_roots"


# --- rights ----------------------------------------------------------------------------------

def test_rights_are_given_and_the_mask_follows(pads, decl):
    N.setup(decl, i18n.t, _Log())
    log = _Log()
    said = N.set_rights("alice", "bob2", N.R, decl, i18n.t, log)
    acl, _ = N.read_acl(str(pads / "alice.md"))
    assert acl.users == {50003: 4} and acl.mask == 4 and acl.other == 0
    assert said == "alice's notepad: bob2 — read"
    assert log.events == [("notepad", {"op": "rights", "notepad": "alice", "account": "bob2",
                                       "read": True, "write": False})]


def test_rights_taken_back_leave_no_entry(pads, decl):
    N.setup(decl, i18n.t, _Log())
    N.set_rights("alice", "bob2", N.R | N.W, decl, i18n.t, _Log())
    N.set_rights("alice", "bob2", 0, decl, i18n.t, _Log())
    acl, _ = N.read_acl(str(pads / "alice.md"))
    assert acl.users == {}


def test_the_teams_notepad_follows_the_team_not_a_right(pads, decl):
    N.setup(decl, i18n.t, _Log())
    with pytest.raises(N.NotepadError) as err:
        N.set_rights("equipe", "carol", N.R, decl, i18n.t, _Log())
    assert err.value.key == "team_follows_team"


def test_a_right_for_no_account_is_refused(pads, decl):
    N.setup(decl, i18n.t, _Log())
    with pytest.raises(N.NotepadError) as err:
        N.set_rights("alice", "nobody-here", N.R, decl, i18n.t, _Log())
    assert err.value.key == "no_account"


# --- what is seen ----------------------------------------------------------------------------

def test_a_mask_cut_by_chmod_is_seen_and_repaired(pads, decl):
    N.setup(decl, i18n.t, _Log())
    N.set_rights("alice", "bob2", N.R | N.W, decl, i18n.t, _Log())
    os.chmod(pads / "alice.md", 0o600)          # the owner's chmod: the mask becomes ---
    pad = N.look("alice", decl, who=(50003, set()))
    assert "mask" in pad.problems and pad.mine == 0
    log = _Log()
    N.repair("alice", decl, i18n.t, log)
    pad = N.look("alice", decl, who=(50003, set()))
    # "owner": the files are this account's here (fchown is a seam).
    assert [p for p in pad.problems if p != "owner"] == [] and pad.mine == 6
    assert log.events == [("notepad", {"op": "repair", "notepad": "alice"})]


def test_a_notepad_replaced_by_a_rename_is_seen(pads, decl):
    N.setup(decl, i18n.t, _Log())
    new = pads / "bob2.new"
    new.write_text("x")
    os.chmod(new, 0o644)
    os.replace(new, pads / "bob2.md")              # measured: the ACL lost, born 0644
    assert "open_to_all" in N.look("bob2", decl).problems


def test_the_teams_notepad_out_of_date_is_seen_and_brought_back(pads, decl):
    N.setup(decl, i18n.t, _Log())
    bigger = Declaration(master="master", members={"alice": [], "bob2": [], "carol": []})
    assert "team_out_of_date" in N.look("equipe", bigger).problems
    log = _Log()
    assert N.sync_team(bigger, i18n.t, log) == i18n.t("notepads.done.team_sync")
    assert N.look("equipe", bigger).problems == []
    assert log.events[0][1]["op"] == "team_sync" and "carol" in log.events[0][1]["accounts"]


def test_a_member_removed_loses_the_teams_notepad(pads, decl):
    N.setup(decl, i18n.t, _Log())
    smaller = Declaration(master="master", members={"alice": []})
    N.sync_team(smaller, i18n.t, _Log())
    acl, _ = N.read_acl(str(pads / "equipe.md"))
    assert 50003 not in acl.users


def test_nothing_to_bring_back_writes_nothing(pads, decl):
    N.setup(decl, i18n.t, _Log())
    log = _Log()
    assert N.sync_team(decl, i18n.t, log) is None and log.events == []


def test_what_i_may_do_is_the_kernels_rule(pads, decl):
    N.setup(decl, i18n.t, _Log())
    assert N.look("equipe", decl, who=(50002, set())).mine == 6
    assert N.look("equipe", decl, who=(50004, set())).mine == 0       # carol, not in the team
    assert N.look("alice", decl, who=(50003, set())).mine == 0        # private


# --- reading and editing ---------------------------------------------------------------------

def test_reading_is_the_files_text(pads, decl, monkeypatch):
    N.setup(decl, i18n.t, _Log())
    (pads / "equipe.md").write_text("prod: ok\n")
    monkeypatch.setattr("bob._sandbox._invoker_identity", lambda: None)
    assert N.read_text("equipe") == "prod: ok\n"


def test_an_edit_rewrites_in_place_and_writes_the_sizes(pads, decl, monkeypatch):
    """In place (O_TRUNC): measured, a rename would lose the ACL."""
    N.setup(decl, i18n.t, _Log())
    N.set_rights("alice", "bob2", N.R | N.W, decl, i18n.t, _Log())
    path = pads / "alice.md"
    path.write_text("old old old text\n")       # longer than the new: the rewrite truncates
    inode = os.stat(path).st_ino
    monkeypatch.setattr("bob._sandbox._invoker_identity", lambda: None)
    monkeypatch.setenv("EDITOR", "true")

    def editor(cmd):
        Path(cmd[-1]).write_text("new text\n")
        return 0
    log = _Log()
    said = N.edit("alice", i18n.t, log, run_editor=editor)
    assert path.read_text() == "new text\n" and os.stat(path).st_ino == inode
    acl, has = N.read_acl(str(path))
    assert has and acl.users == {50003: 6}
    assert said == "alice's notepad saved (17 → 9 bytes)"
    assert log.events == [("notepad", {"op": "edit", "notepad": "alice", "before": 17, "after": 9})]


def test_an_edit_that_changes_nothing_writes_nothing(pads, decl, monkeypatch):
    N.setup(decl, i18n.t, _Log())
    monkeypatch.setattr("bob._sandbox._invoker_identity", lambda: None)
    monkeypatch.setenv("EDITOR", "true")
    log = _Log()
    said = N.edit("alice", i18n.t, log, run_editor=lambda cmd: 0)
    assert said == "alice's notepad: unchanged, nothing written" and log.events == []


def test_an_editor_that_fails_writes_nothing(pads, decl, monkeypatch):
    N.setup(decl, i18n.t, _Log())
    (pads / "alice.md").write_text("keep\n")
    monkeypatch.setattr("bob._sandbox._invoker_identity", lambda: None)
    monkeypatch.setenv("EDITOR", "true")

    def editor(cmd):
        Path(cmd[-1]).write_text("half\n")
        return 1
    log = _Log()
    said = N.edit("alice", i18n.t, log, run_editor=editor)
    assert (pads / "alice.md").read_text() == "keep\n" and "error" in said and log.events == []


def test_editing_needs_root(pads, monkeypatch):
    # v0.53.0 (B-091) — an editor set, as the other edit tests do: the Debian
    # build's container has no nano, no vi and no $EDITOR, and the edit then
    # stopped at "no_editor" before reaching the check this test is about.
    monkeypatch.setenv("EDITOR", "true")
    monkeypatch.setattr(N.os, "geteuid", lambda: 1000)
    with pytest.raises(N.NotepadError) as err:
        N.edit("alice", i18n.t, _Log(), run_editor=lambda cmd: 0)
    assert err.value.key == "needs_root"


def test_the_editor_is_visual_editor_then_nano_then_vi(monkeypatch):
    monkeypatch.delenv("VISUAL", raising=False)
    monkeypatch.setenv("EDITOR", "vim -n")
    assert N.editor() == ["vim", "-n"]
    monkeypatch.setenv("VISUAL", "emacs")
    assert N.editor() == ["emacs"]
    monkeypatch.delenv("VISUAL")
    monkeypatch.delenv("EDITOR")
    monkeypatch.setattr("shutil.which", lambda name: "/bin/vi" if name == "vi" else None)
    assert N.editor() == ["/bin/vi"]          # measured: no nano on Alpine, busybox vi


def test_the_editor_runs_as_the_calling_account(monkeypatch):
    """Under sudo, the job runs in a child that became the caller first."""
    calls = []
    monkeypatch.setattr(N.os, "geteuid", lambda: 0)
    monkeypatch.setattr("bob._sandbox._invoker_identity", lambda: (50002, 50002, [50002]))
    monkeypatch.setattr(N.os, "fork", lambda: calls.append("fork") or 4242)
    monkeypatch.setattr(N.os, "pipe", lambda: (98, 99))
    monkeypatch.setattr(N.os, "close", lambda fd: None)
    monkeypatch.setattr(N.os, "read", lambda fd, n: b"")
    monkeypatch.setattr(N.os, "waitpid", lambda pid, flags: (pid, 0))
    code, out = N._as_caller(lambda: b"never in the parent")
    assert calls == ["fork"] and (code, out) == (0, b"")


# --- the journal, the team, the screen -----------------------------------------------------

@pytest.mark.parametrize("data, said", [
    ({"op": "create", "notepad": "alice"}, "notepad created — alice"),
    ({"op": "rights", "notepad": "alice", "account": "bob2", "read": True, "write": False},
     "notepad rights — alice: bob2, read"),
    ({"op": "edit", "notepad": "alice", "before": 4, "after": 9}, "notepad edited — alice: 4 → 9 bytes"),
    ({"op": "team_sync", "notepad": "equipe", "accounts": ["alice", "master"]},
     "team notepad opened to — alice, master"),
    ({"op": "repair", "notepad": "alice"}, "notepad repaired — alice"),
])
def test_each_notepad_event_is_said_never_its_text(data, said):
    from bob import _names
    event = journals.Event(number=1, kind="notepad", at="", who={}, data=data)
    assert _names.plain(journals.event_text(event, i18n.t)) == said


def test_a_team_change_brings_the_teams_notepad_along(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(team, "CONF", tmp_path / "team.conf")
    monkeypatch.setattr(team, "write", lambda d: "digest")
    monkeypatch.setattr(team, "_record", lambda *a, **k: None)
    monkeypatch.setattr(team, "_account_exists", lambda name: True)
    monkeypatch.setattr(team, "gate", lambda *a, **k: True)
    monkeypatch.setattr(team, "load", lambda: Declaration(master="master", members={}))
    monkeypatch.setattr(N, "sync_team", lambda d, t, rec: seen.append(sorted(d.members)) or "synced")
    lines = team.command(["grant", "alice", "note"], i18n.t)
    assert seen == [["alice"]] and lines[-1] == "synced"


def test_a_notepad_that_cannot_follow_is_said_not_raised(monkeypatch, tmp_path):
    said = []

    def fails(*a):
        raise N.NotepadError("not_applied")
    monkeypatch.setattr(N, "sync_team", fails)
    assert team._sync_notepad(Declaration(master="m"), i18n.t, said.append) is None
    assert "could not follow the team" in said[0]


def test_the_screen_offers_to_create_what_is_missing_then_lists_them(pads, decl):
    from bob.tui import notepads as TN
    body, targets = TN.rows(decl, i18n.t, who=(50002, set()))
    assert targets == ["create"] and "Create what is missing (5)" in body[0][0]
    N.setup(decl, i18n.t, _Log())
    body, targets = TN.rows(decl, i18n.t, who=(50002, set()))
    assert [p.name for p in targets] == ["equipe", "alice", "bob2", "master"]
    assert "you: read and write" in body[0][0] and "you: no access" in body[2][0]


def test_the_screen_says_whats_wrong(pads, decl):
    from bob.tui import notepads as TN
    N.setup(decl, i18n.t, _Log())
    N.set_rights("alice", "bob2", N.R, decl, i18n.t, _Log())
    os.chmod(pads / "alice.md", 0o600)
    body, _targets = TN.rows(decl, i18n.t, who=(50003, set()))
    row = next(text for text, kind in body if "alice's notepad" in text)
    assert "its mask cuts rights its entries give" in row


def test_a_teams_notepad_opened_to_all_is_repaired(pads, decl):
    """Measured on the real Fedora (28 November 2026): after a chmod o+r, the
    repair said "nothing to do" and the notepad stayed readable by all."""
    N.setup(decl, i18n.t, _Log())
    os.chmod(pads / "equipe.md", 0o664)
    assert "open_to_all" in N.look("equipe", decl).problems
    log = _Log()
    N.repair("equipe", decl, i18n.t, log)
    assert "open_to_all" not in N.look("equipe", decl).problems and log.events[0][1]["op"] == "team_sync"


# --- the screen, key by key ----------------------------------------------------------------
# A fake screen that RAISES (a BaseException) when its keys run out: a fake
# screen answering a default key looped forever on 20 November.

class _Curses:
    A_BOLD, A_REVERSE, A_NORMAL, A_DIM, A_UNDERLINE = 1, 2, 0, 4, 8
    KEY_UP, KEY_DOWN, KEY_PPAGE, KEY_NPAGE, KEY_ENTER = 1001, 1002, 1003, 1004, 1005
    KEY_LEFT, KEY_RIGHT, KEY_HOME, KEY_END, KEY_BACKSPACE, KEY_DC = 1006, 1007, 1008, 1009, 1010, 1011
    KEY_F1, KEY_F2, KEY_F3, KEY_F4, KEY_F5 = 265, 266, 267, 268, 269
    COLOR_BLACK, COLOR_RED, COLOR_GREEN, COLOR_YELLOW = 0, 1, 2, 3
    COLOR_BLUE, COLOR_MAGENTA, COLOR_CYAN, COLOR_WHITE = 4, 5, 6, 7

    class error(Exception):
        pass

    @staticmethod
    def curs_set(_n):
        return 0

    @staticmethod
    def color_pair(n):
        return n << 8

    @staticmethod
    def has_colors():
        return False


class _KeysRanOut(BaseException):
    pass


class _Screen:
    def __init__(self, keys):
        self._keys = list(keys)
        self.rows: "dict[int, str]" = {}
        self.frames: "list[str]" = []

    def getmaxyx(self):
        return 30, 160

    def erase(self):
        self.rows.clear()

    clear = erase

    def addstr(self, row, col, text, attr=0):
        line = self.rows.get(row, "")
        self.rows[row] = line[:col].ljust(col) + text + line[col + len(text):]

    def addnstr(self, row, col, text, n, attr=0):
        self.addstr(row, col, text[:n], attr)

    def move(self, *_a):
        pass

    def clrtoeol(self):
        pass

    def keypad(self, *_a):
        pass

    def refresh(self):
        pass

    def getch(self):
        self.frames.append("\n".join(self.rows[k] for k in sorted(self.rows)))
        if not self._keys:
            raise _KeysRanOut("the screen asked for one key more than the test gave")
        return self._keys.pop(0)


@pytest.fixture
def screen(pads, decl, monkeypatch):
    import sys
    monkeypatch.setitem(sys.modules, "curses", _Curses)
    monkeypatch.setattr(team, "load", lambda: decl)
    monkeypatch.setattr(N, "reader", lambda: (50002, set()))
    N.setup(decl, i18n.t, _Log())
    from bob.tui import notepads as TN
    return TN


def test_the_list_announces_read_edit_permissions_and_back(screen):
    scr = _Screen([27])
    screen.run(scr, _Curses, i18n.t, False)
    frame = scr.frames[0]
    assert "e edit" in frame and "p permissions" in frame and "Esc back" in frame
    assert "Nothing here is secret" in frame


def test_enter_reads_the_notepad(screen, pads, monkeypatch):
    (pads / "equipe.md").write_text("prod: green\n")
    monkeypatch.setattr("bob._sandbox._invoker_identity", lambda: None)
    scr = _Screen([_Curses.KEY_DOWN, 10, 27, 27])   # v0.50.0: the secret notepad's row first
    screen.run(scr, _Curses, i18n.t, False)
    assert "prod: green" in scr.frames[2]


def test_without_root_edit_and_permissions_say_the_command(screen, monkeypatch):
    monkeypatch.setattr(screen.os, "geteuid", lambda: 1000)
    scr = _Screen([_Curses.KEY_DOWN, ord("e"), ord("p"), 27])
    screen.run(scr, _Curses, i18n.t, False)
    assert all("sudo bob --manage-team" in f for f in scr.frames[2:4])


def test_in_the_child_of_a_split_the_screen_edits_without_root(screen, monkeypatch):
    """v0.46.0 (B-055 step 4): the account behind sudo runs the screen; its
    root operations go to the parent — the screen no longer refuses."""
    from bob import _collector
    monkeypatch.setattr(screen.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(_collector, "_IN_CHILD", True)
    edited = []
    monkeypatch.setattr(N, "edit", lambda name, t, record, run_editor=None: edited.append(name) or "edited")
    monkeypatch.setattr(screen, "_suspended", lambda stdscr, curses, job: job())   # the editor is the fake above
    scr = _Screen([_Curses.KEY_DOWN, ord("e"), 27])
    screen.run(scr, _Curses, i18n.t, False)
    assert edited and not any("sudo bob --manage-team" in f for f in scr.frames[1:])


def test_permissions_space_walks_the_rights_and_enter_applies_them(screen, monkeypatch):
    applied = []
    monkeypatch.setattr(team, "_actor", lambda: "alice")
    monkeypatch.setattr(N, "set_rights", lambda name, account, rights, decl, t, rec:
                        applied.append((name, account, rights)) or f"{account} {rights}")
    # down to alice's notepad (equipe, alice), p; Space twice on bob2 (read → read and write), Enter.
    # v0.51.0 — the grid of every member's rights: the cursor starts on the
    # first member (alice), in alice's notepad's column; down to bob2.
    # ("owner" is a seam here, not repairable: p opens the permissions, not the repair.)
    scr = _Screen([_Curses.KEY_DOWN, _Curses.KEY_DOWN, ord("p"), _Curses.KEY_DOWN, ord(" "), ord(" "), 10, 27, 27])
    screen.run(scr, _Curses, i18n.t, False)
    assert applied == [("alice", "bob2", N.R | N.W)]
    assert "Who may read or write which notepad" in scr.frames[3]


def test_the_teams_notepad_has_no_permissions_of_its_own(screen):
    scr = _Screen([_Curses.KEY_DOWN, ord("p"), 27])
    screen.run(scr, _Curses, i18n.t, False)
    assert "opens to the team's members" in scr.frames[2]


def test_p_offers_the_repair_of_what_a_repair_sets_right(screen, pads, monkeypatch):
    repaired = []
    # the actor owns the notepad: the repair is within its perimeter, asked only
    # the once (the repair confirmation) — without this seam _within reads the
    # ambient login and, for one outside the perimeter with full sudo, asks a
    # second time (the quirk B-123: green in CI, where the login resolves away).
    monkeypatch.setattr(team, "_actor", lambda: "alice")
    monkeypatch.setattr(N, "repair", lambda name, decl, t, rec: repaired.append(name) or "repaired")
    os.chmod(pads / "alice.md", 0o644)          # open to every account: repairable
    scr = _Screen([_Curses.KEY_DOWN, _Curses.KEY_DOWN, ord("p"), ord("y"), 27])
    screen.run(scr, _Curses, i18n.t, False)
    assert repaired == ["alice"] and "readable by every account" in scr.frames[3]
