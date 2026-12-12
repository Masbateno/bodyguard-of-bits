"""v0.50.0 — a package's or a tool's name in blue, on every screen.

Decided with the user (11 December 2026): on the secret notepad, "pass" set
apart from its bold warning, then "pour un nom de paquet ou outil en général",
then "passe tous les écrans". bob/_names.py finds the names (a closed list,
case counting), the shared drawer colours them (bob/tui/fixlog.put_marked,
fixlog._draw), --explain too; never inside a command (a mark, a verbatim line,
a backquoted literal, a tool followed by an option or run by sudo), a path, a
file or a unit name. The words the prose uses otherwise are left out. Then
the same day: the blue "avec les textes jaunes" only, never in a menu, nor
in a report or a file's text; distributions' names blue too.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from bob import _names as N
from bob import i18n
from tests.test_v0450_notepads import _Curses, _Screen


def tools(text: str) -> "list[str]":
    return [piece for piece, kind in N.segments(N.tools_marked(text)) if kind == "tool"]


@pytest.mark.parametrize("text, found", [
    ("Docker host — exposed ports, iptables bypass", ["Docker", "iptables"]),
    ("your own sudo or doas, the team's perimeter", ["sudo", "doas"]),
    ("pending (apt, dnf, zypper, pacman, apk), APT cache age", ["apt", "dnf", "zypper", "pacman", "apk", "APT"]),
    ("BOB could not tell which ports sshd answers on", ["sshd"]),
    ("Config files (SSH, Bash, APT, Samba)", ["SSH", "Bash", "APT", "Samba"]),
    ("Rotation des logs — configuration logrotate, stockage persistant journald", ["logrotate", "journald"]),
])
def test_the_names_of_tools_are_found(text, found):
    assert tools(text) == found


@pytest.mark.parametrize("text", [
    "BOB reports neither a pass nor a failure",                 # pass: a word of the prose
    "h aide   Échap retour",                                     # aide: French for help
    "DOCKER ANALYSIS", "SAMBA", "LINUX",                         # a heading in capitals
    "/etc/{passwd,shadow,sudoers}", "/usr/sbin/sshd", "~/.ssh/authorized_keys", "smbd.service",
    "sshd_config", "apt-listchanges.conf", "bob --manage-team", "wg0",
    "To add a note: sudo bob --manage-logs",                     # a command the prose writes
    "Check with: sudo iptables -t raw -S", "Generate a new key: ssh-keygen -t ed25519",
    "sudo sed -i s/yes/no/ x", "sudo nano /etc/ssh/sshd_config",
    "read `ufw status` again",                                   # a literal
])
def test_what_is_not_a_tool_named_by_the_prose_stays_as_it_is(text):
    assert tools(text) == []
    assert N.tools_marked(text) == text


@pytest.mark.parametrize("text, found", [
    ("Debian/Ubuntu: apt install", ["Debian", "Ubuntu", "apt"]),
    ("Arch/Fedora/RHEL, Alpine", ["Arch", "Fedora", "RHEL", "Alpine"]),
    ("on Linux Mint (Mint 22), openSUSE Leap 16", ["Linux Mint", "Mint", "openSUSE Leap"]),
    ("Debian-family hosts, Ubuntu's mirrors, Raspberry Pi OS", ["Debian", "Ubuntu", "Raspberry Pi OS"]),
    ("Linux Mint, Arch Linux, any GNU/Linux, a Linux capability", ["Linux Mint", "Arch Linux", "Linux", "Linux"]),
    ("Alpine's and OpenBSD's privilege tool", ["Alpine", "OpenBSD"]),
])
def test_the_names_of_distributions_are_blue_too(text, found):
    """The user, 11 December 2026: "tu peux rajouter aussi les noms de
    distribution en bleu" — beside a slash or a hyphen too."""
    assert tools(text) == found


@pytest.mark.parametrize("text", ["RHELxx", "the arch of the CPU", "a mint condition", "OpenRC on its own"])
def test_what_only_looks_like_a_distribution_stays_as_it_is(text):
    assert tools(text) == []


def test_a_mark_already_there_keeps_its_words():
    text = "run " + N.tone("sudo ufw enable", "verbatim") + " as " + N.mark("alice") + ", then ufw"
    marked = N.tools_marked(text)
    assert [(p, k) for p, k in N.segments(marked)] == [
        ("run ", None), ("sudo ufw enable", "verbatim"), (" as ", None), ("alice", "name"), (", then ", None),
        ("ufw", "tool")]
    assert N.tools_marked(marked) == marked                     # marked once, never twice


def test_every_package_bob_installs_is_a_tool_but_the_words_of_the_prose():
    from bob.checks._run import _PACKAGE_NAMES
    words = {"pass", "aide", "microcode"}
    missing = {name for name in _PACKAGE_NAMES if "-" not in name and name not in words} - N.TOOL_NAMES
    assert missing <= {"pwquality", "clamav-daemon"} or not missing, missing


def test_the_words_of_the_prose_are_not_in_the_list():
    assert not {"pass", "aide", "su", "mount", "at", "named", "bind", "audit", "microcode", "wg",
                "bob", "BOB", "ping", "echo", "find", "touch", "man", "less", "more", "date", "sort",
                "watch", "node", "init", "stat"} & N.TOOL_NAMES


@pytest.mark.parametrize("text, found", [
    ("multipass / lxd via snap is common", ["multipass", "lxd", "snap"]),
    ("Snap is rarely available inside containers", ["Snap"]),
    ("Kernel log (dmesg) accessible; use mokutil to check state", ["dmesg", "mokutil"]),
    ("so ftp, curl and git can log in", ["ftp", "curl", "git"]),
    ("create a LUKS volume (cryptsetup luksFormat) on a KVM gateway", ["cryptsetup", "KVM"]),
    ("Neither SELinux (Red Hat / Fedora family) nor AppArmor", ["SELinux", "Red Hat", "Fedora", "AppArmor"]),
    ("containerd, CRI-O, VirtualBox and VMware; browsers, snaps", ["containerd", "CRI-O", "VirtualBox", "VMware",
                                                                   "snaps"]),
], ids=["snap", "Snap", "dmesg", "git", "cryptsetup", "SELinux", "CRI-O"])
def test_the_programs_explain_names_are_blue(text, found):
    """The user, 11 December 2026: "il y a des manques dans les clés explain,
    snap par exemple n'est pas en bleu"."""
    assert tools(text) == found


@pytest.mark.parametrize("text", ["the {snap} profiles", "/var/snap/microk8s", "snap-installed tools"])
def test_snap_in_a_path_or_a_placeholder_stays_as_it_is(text):
    assert tools(text) == []


def _fr_en():
    out = []
    for lang in ("en", "fr"):
        data = json.loads((Path(N.__file__).parent / "locales" / f"{lang}.json").read_text(encoding="utf-8"))
        stack = [data]
        while stack:
            node = stack.pop()
            for v in node.values():
                if isinstance(v, dict):
                    stack.append(v)
                elif isinstance(v, str):
                    out.append(v)
    return out


def test_no_word_of_the_french_prose_is_taken_for_a_tool():
    """Measured on both locales when the list was written (11 December 2026):
    each name found is a program's. The French words that are also names of
    tools ("aide") stay out — a new one fails here."""
    found = {piece for text in _fr_en() for piece in tools(text)}
    assert not found - N.TOOL_NAMES - N.DISTRO_NAMES - N.NET_NAMES
    assert "aide" not in found and "pass" not in found


class _Drawn(_Screen):
    def __init__(self):
        super().__init__([])
        self.pieces: "list[tuple[str, int]]" = []

    def addstr(self, row, col, text, attr=0):
        self.pieces.append((text, attr))
        super().addstr(row, col, text, attr)


@pytest.fixture(autouse=True)
def _english(monkeypatch):
    before = i18n.current_lang()
    i18n.init("en")
    monkeypatch.setitem(sys.modules, "curses", _Curses)
    monkeypatch.setattr(_Curses, "color_pair", staticmethod(lambda n: n << 8), raising=False)
    yield
    i18n.init(before)


def _draw(body, has_color=True):
    from bob.tui import fixlog as _fl
    scr = _Drawn()
    _fl._draw(scr, _Curses, i18n.t, "title", body, (), has_color, 0, None, "")
    return dict(scr.pieces)


def test_a_yellow_line_draws_a_tool_in_blue():
    """The user, 11 December 2026: "en gros la coloration bleu doit apparaitre
    avec les textes jaunes"."""
    from bob.tui._palette import TOOL
    drawn = _draw([("  ⚠ ufw is inactive", "warn")])
    assert drawn["ufw"] == _Curses.color_pair(TOOL) | _Curses.A_BOLD
    assert " is inactive" in drawn


@pytest.mark.parametrize("kind", ["info", "ok", "alert", "body"])
def test_a_line_that_is_not_yellow_carries_no_blue(kind):
    drawn = _draw([("  ufw is inactive", kind)])
    assert "ufw" not in drawn and "  ufw is inactive" in drawn


def test_a_menus_entries_carry_no_blue():
    """The user, 11 December 2026: "la coloration bleu des outils ne doit pas
    apparaitre dans les menus comme bob --manage-team, le cron en bleu au
    milieu des entrées est étrange"."""
    drawn = _draw([("  ⏲ the cron journal: 3 entries", "body")])
    assert "cron" not in drawn and drawn["  ⏲ the cron journal: 3 entries"] == _Curses.A_NORMAL


def test_a_helps_text_carries_no_blue():
    from bob.tui import _help
    body = _help.lines("secret", i18n.t)
    assert {k for _l, k in body} <= {"body", "title"}
    drawn = _draw([(text, kind) for text, kind in body if "nano" in text])
    assert "nano" not in drawn and "vim" not in drawn


def test_a_commands_line_keeps_its_violet_whole():
    from bob.tui._palette import VERBATIM
    drawn = _draw([("    ufw allow 22/tcp", "verbatim")])
    assert drawn["    ufw allow 22/tcp"] == _Curses.color_pair(VERBATIM) and "ufw" not in drawn


def test_the_line_under_the_cursor_is_drawn_whole():
    from bob.tui import fixlog as _fl
    scr = _Drawn()
    _fl._draw(scr, _Curses, i18n.t, "title", [("  ⚠ ufw is inactive", "warn")], (), True, 0, 0, "")
    assert not any(text == "ufw" for text, _a in scr.pieces)


def test_a_menus_yellow_line_is_drawn_by_its_screen():
    """On a menu a colour says an entry's state (the journals' chains on
    --manage-logs): its yellow lines carry no blue unless the screen marks
    them itself."""
    from bob.tui import fixlog as _fl
    scr = _Drawn()
    _fl._draw(scr, _Curses, i18n.t, "title", [("  first", "body"), ("  ⚠ the cron journal", "warn")],
              (), True, 0, 0, "")
    assert not any(text == "cron" for text, _a in scr.pieces)


def _explain_drawn(monkeypatch, texts, notes=()):
    """--explain's detail screen drawn once: (text, tools) of each line it
    draws piece by piece, the marks kept."""
    from bob import explain
    seen = []

    def put(stdscr, curses, row, col, text, attr, has_color, width, tools=False):
        seen.append(text.strip())
    monkeypatch.setattr("bob.tui.fixlog.put_marked", put)
    monkeypatch.setattr(explain, "_init_colors", lambda: False)
    monkeypatch.setattr(explain, "get_cis_ref", lambda norm: "")
    monkeypatch.setattr(explain, "_benchmark_rows", lambda norm: [])
    monkeypatch.setattr(explain, "profile_notes_for_display", lambda norm, t: list(notes))
    monkeypatch.setattr("bob.tui._keys.complete_escape", lambda s, c, ch: ch)
    explain._detail_screen(_Screen([27]), "x", lambda key, **kw: texts.get(key, key))
    return seen


def test_explain_colours_its_prose_not_its_lines_to_reproduce(monkeypatch):
    """--explain draws its lines itself. The user, 11 December 2026 ("dans les
    clés explain aussi", then the blue in the prose too): a tool its prose
    names in blue, a command its prose writes in violet; a line to reproduce
    (indented) violet whole, with no blue in it, even "ufw reload"."""
    texts = {"explain.x.title": "A title", "explain.x.why": "ufw is off.",
             "explain.x.how": "1. Turn it on, then check: sudo ufw status\n   ufw reload"}
    seen = _explain_drawn(monkeypatch, texts, ["nftables differs here.", "nftables, check: sudo nft list ruleset"])
    assert N.segments(seen[0]) == [("ufw", "tool"), (" is off.", None)]
    assert N.segments(seen[1]) == [("1. Turn it on, then check: ", None), ("sudo ufw status", "verbatim")]
    # The notes at the foot (orange): their commands only, no blue (the user,
    # the same evening: "pareil dans les lignes orange de pied de clés explain").
    assert N.segments(seen[2]) == [("\u24d8  nftables, check: ", None), ("sudo nft list ruleset", "verbatim")]
    assert len(seen) == 3                    # "   ufw reload" drawn whole, the first note without any mark


def test_explain_draws_a_backquoted_literal_violet(monkeypatch):
    texts = {"explain.x.title": "A title", "explain.x.why": "Run `apt update` once.", "explain.x.how": "1. Done."}
    seen = _explain_drawn(monkeypatch, texts)
    assert N.segments(seen[0]) == [("Run `", None), ("apt update", "verbatim"), ("` once.", None)]


def test_put_marked_names_tools_in_blue_only_when_asked():
    """--manage-cron's and --manage-logs' lists draw through put_marked: their
    entries carry no blue; a message asks for it (tools=True)."""
    from bob.tui import fixlog as _fl
    from bob.tui._palette import TOOL
    scr = _Drawn()
    _fl.put_marked(scr, _Curses, 3, 0, "  a cron job", 0, True, 80)
    assert "cron" not in dict(scr.pieces)
    scr = _Drawn()
    _fl.put_marked(scr, _Curses, 3, 0, "  a cron job", 0, True, 80, tools=True)
    assert dict(scr.pieces)["cron"] == _Curses.color_pair(TOOL) | _Curses.A_BOLD


@pytest.mark.parametrize("message, blue", [("⚠ No sendmail on this host.", True),
                                           ("✔ sendmail answered.", False)],
                         ids=["warning", "ok"])
def test_a_cron_warning_names_its_tools_in_blue(monkeypatch, message, blue):
    from bob.tui import cron
    from bob.tui._palette import TOOL
    monkeypatch.setattr(cron, "_curses", _Curses, raising=False)
    monkeypatch.setattr(_Curses, "has_colors", staticmethod(lambda: True))
    monkeypatch.setattr("bob.tui._chrome.draw_text", lambda *a, **k: None)
    monkeypatch.setattr("bob.tui._chrome.draw_header", lambda *a, **k: None)

    class Scr(_Drawn):
        def get_wch(self):
            return "x"
    scr = Scr()
    cron._curses_status_flash(scr, i18n.t, message)
    assert (("sendmail", _Curses.color_pair(TOOL) | _Curses.A_BOLD) in scr.pieces) is blue


def test_the_list_of_explain_is_a_menu_without_blue():
    from bob import explain
    scr = _Drawn()
    explain._draw_rows(scr, _Curses, [("  ufw is inactive", "key"), ("  ufw is gone", "key")], 1, 0, 10, 80, True)
    assert not any(text == "ufw" for text, _a in scr.pieces)


def test_a_files_own_text_is_never_coloured():
    """The user, 11 December 2026: "les logs d'audit doivent être entièrement
    sans couleurs" — what a file holds (a notepad, a copy) is shown as it is."""
    drawn = _draw([("  ufw allow 22/tcp  # our rule", "raw")])
    assert drawn["  ufw allow 22/tcp  # our rule"] == _Curses.A_NORMAL and "ufw" not in drawn


def test_an_audit_reports_lines_are_drawn_without_any_colour(monkeypatch, tmp_path):
    from bob import manage_logs as ml
    monkeypatch.setattr("bob.tui._chrome.draw", lambda *a, **k: None)
    monkeypatch.setattr("bob.tui._chrome.draw_header", lambda *a, **k: None)
    scr = _Drawn()
    content = [("  1 │ [WARN] ufw is inactive — sshd listens on 22", "report"), ("  a note on ufw", "body")]
    ml._draw_preview(scr, tmp_path / "r.txt", i18n.t, {}, content, 0, 10, (), "title", "", True)
    texts = [text for text, _a in scr.pieces]
    assert "  1 │ [WARN] ufw is inactive — sshd listens on 22" in texts
    assert "ufw" not in texts                         # neither the report's nor the note's


# --------------------------------------------------------------------------
# The commands a sentence writes, violet (the user, 11 December 2026: "une
# commande doit être entièrement violette"; on the SSH knowledge base,
# "OpenSSH_9.6p1 Ubuntu-3ubuntu13.20 devrait être bleu et sshd -V violet")
# --------------------------------------------------------------------------

def commands(text: str) -> "list[str]":
    return [piece for piece, kind in N.segments(N.commands_marked(text)) if kind == "verbatim"]


@pytest.mark.parametrize("text, found", [
    ("Version: OpenSSH_9.9p1 (sshd -V)", ["sshd -V"]),
    ("Default of this version: yes (sshd -T -f /dev/null)", ["sshd -T -f /dev/null"]),
    ("At a login (bash --login -i): 1000", ["bash --login -i"]),
    ("depends on the destination: ssh -G <destination> prints it.", ["ssh -G <destination>"]),
    ("Measuring: testparm is asked what Samba applies (testparm -s -v)…", ["testparm -s -v"]),
    ("une liste de paquets avec *) : apt-cache policy PAQUET le dit.", ["apt-cache policy PAQUET"]),
    ("4. Check the result: sudo -l -U <user>", ["sudo -l -U <user>"]),
    ("3. Restart the kubelet (MicroK8s: sudo snap restart microk8s.daemon-kubelite).",
     ["sudo snap restart microk8s.daemon-kubelite"]),
    ("Debian/Ubuntu: sudo dpkg-statoverride --add root sugroup 4750 /usr/bin/su (survives upgrades).",
     ["sudo dpkg-statoverride --add root sugroup 4750 /usr/bin/su"]),
], ids=["version", "default", "login", "client", "samba", "apt-fr", "sudo", "sudo-paren", "sudo-comment"])
def test_a_command_a_sentence_writes_is_found(text, found):
    assert commands(text) == found


@pytest.mark.parametrize("text", [
    "not measured: sshd refuses -T here", "1. Ensure a regular user with sudo rights exists",
    "doas is Alpine's tool in place of sudo.", "/usr/sbin/sshd -T", "sshd -Tx", "the ssh client",
])
def test_what_is_not_a_command_stays_as_it_is(text):
    assert N.commands_marked(text) == text


def test_a_backquoted_literal_is_violet_without_its_backquotes():
    assert N.segments(N.commands_marked("run `apt update` once")) == [
        ("run `", None), ("apt update", "verbatim"), ("` once", None)]


def test_a_mark_already_there_keeps_its_kind_beside_a_command():
    text = "as " + N.mark("alice") + ": sudo -l"
    assert N.segments(N.commands_marked(text)) == [("as ", None), ("alice", "name"), (": ", None),
                                                   ("sudo -l", "verbatim")]


def test_a_tool_inside_a_command_stays_violet():
    """prose_marked: the commands first, then the tools, never inside them."""
    assert N.segments(N.prose_marked("ufw first, then apt-cache policy PACKAGE says it")) == [
        ("ufw", "tool"), (" first, then ", None), ("apt-cache policy PACKAGE", "verbatim"), (" says it", None)]


def test_a_manual_pages_name_is_not_a_tool():
    assert tools("given by bash (bash(1)), see sshd(8)") == ["bash"]


@pytest.mark.parametrize("kind", ["body", "info", "warn", "title"])
def test_a_line_draws_the_command_it_writes_in_violet(kind):
    from bob.tui._palette import VERBATIM
    drawn = _draw([("  Applied: no (sshd -T)", kind)])
    assert drawn["sshd -T"] == _Curses.color_pair(VERBATIM) | _Curses.A_BOLD


@pytest.mark.parametrize("kind", ["raw", "verbatim"])
def test_a_files_text_or_a_command_line_gets_no_violet_inside(kind):
    drawn = _draw([("  Applied: no (sshd -T) `x`", kind)])
    assert "sshd -T" not in drawn and "  Applied: no (sshd -T) `x`" in drawn


def test_a_command_cut_by_the_wrap_stays_violet_on_both_lines():
    from bob.tui import fixlog as _fl
    text = "  Default of this version: without-password (sshd -T -f /dev/null)"
    lines = [ln for ln, _k in _fl._wrap([(text, "body")], 62)]
    assert len(lines) == 2
    assert N.segments(lines[0])[-1] == ("sshd -T -f ", "verbatim")
    assert N.segments(lines[1])[:2] == [("      ", None), ("/dev/null", "verbatim")]


def test_a_files_line_keeps_its_verdicts_colour_and_nothing_inside():
    """--manage-config's view of a file: a line BOB marks takes its verdict's
    colour, and the file's text is shown as it is: no blue, no violet."""
    from types import SimpleNamespace

    from bob.tui import config
    line = "alias up='sudo apt update'  # `date` (sshd -T) ufw"
    body = config.file_lines(i18n.t, SimpleNamespace(tool="bashrc"), line + "\n", [])
    drawn = _draw(body[:1])
    assert "ufw" not in drawn and "sshd -T" not in drawn and "date" not in drawn
    assert any(line in text for text in drawn)


def test_a_review_diff_shows_the_files_text_as_it_is():
    from bob.tui import ssh_assist
    body = ssh_assist.diff_lines("a\n", "sudo ufw enable `x` (sshd -T)\n", "/etc/x")
    drawn = _draw(body)
    assert "ufw" not in drawn and "sshd -T" not in drawn and "x" not in drawn


def test_a_comparison_with_a_copy_shows_the_files_text_as_it_is():
    from bob.tui import config
    drawn = _draw(config.compare_lines(i18n.t, ["+sudo ufw enable `x` (sshd -T)", "-PermitRootLogin yes"]))
    assert "ufw" not in drawn and "sshd -T" not in drawn


def test_a_knowledge_panels_prose_names_its_tools_but_not_its_headings():
    """The user, 11 December 2026: the blue in the knowledge bases' prose too;
    a heading keeps its colour, a command its violet, a file's line its own."""
    from bob.tui import fixlog as _fl
    body = _fl._wrap(_fl.prose([("  Lines that set it, in the order sshd reads them:", "title"),
                      ("  Dangers: check another account gains root (sudo, doas) before reloading sshd.", "warn"),
                      ("  bash's default: 500 (bash(1)).", "body"),
                      ("  Not measured: what one connection gets (sshd -T -C user=…,addr=… asks sshd).", "info"),
                      ("    /etc/ssh/sshd_config:71  KbdInteractiveAuthentication no", "verbatim"),
                      ("  ✔ sshd -t on /etc/ssh/sshd_config alone: accepted by sshd.", "ok")]), 200)
    assert N.TOOL not in body[0][0] and N.TOOL not in body[4][0]
    assert tools(body[1][0]) == ["sudo", "doas", "sshd"]
    assert [p for p, k in N.segments(body[2][0]) if k == "tool"] == ["bash"]
    # An information line (cyan on grey): its command violet, no blue (the user).
    assert [(p, k) for p, k in N.segments(body[3][0]) if k] == [("sshd -T -C user=…,addr=…", "verbatim")]
    # A green line too ("pareil pour les lignes vertes").
    assert [(p, k) for p, k in N.segments(body[5][0]) if k] == [("sshd -t", "verbatim")]


@pytest.mark.parametrize("module, function", [
    ("ssh_knowledge", "show"), ("bash_knowledge", "show"), ("apt_knowledge", "show"),
    ("apt_knowledge", "entry_panel"), ("apt_knowledge", "pin_panel"), ("samba_knowledge", "show"),
])
def test_every_knowledge_panel_reads_through_read_panel(module, function):
    """Each knowledge base's panel marks its prose (fixlog.read_panel): one
    reading its lines straight with _read would draw them without colour."""
    import importlib
    import inspect
    source = inspect.getsource(getattr(importlib.import_module(f"bob.tui.{module}"), function))
    assert "_fl.read_panel(" in source and "_fl._read(" not in source


@pytest.mark.parametrize("text, found", [
    ("2. Disable for IPv6 too: public Wi-Fi, a LAN-only firewall", ["IPv6", "Wi-Fi", "LAN"]),
    ("TCP/UDP 123 behind a NAT, over a VPN", ["TCP", "UDP", "NAT", "VPN"]),
    ("Restrict SSH to known IPs; SMBv1 is enabled, with PAM", ["SSH", "IPs", "SMBv1", "PAM"]),
], ids=["ipv6", "transport", "ssh"])
def test_the_protocols_and_network_terms_are_blue_too(text, found):
    """The user, 11 December 2026: "IPv4 et IPv6, LAN etc !?", then the same
    blue as the tools, the list taken from the texts."""
    assert tools(text) == found


@pytest.mark.parametrize("text", ["the INPUT, FORWARD and ACCEPT rules", "SSH_AUTH_SOCK", "an IP:port pair",
                                  "IPv6only"])
def test_a_chain_a_variable_or_a_glued_word_is_not_a_protocol(text):
    assert tools(text) == []


def test_explain_keeps_its_header_in_its_own_colour(monkeypatch):
    """The user, 11 December 2026: "il y a des fuites dans les en-têtes des
    clés explain", ICMP blue in "Title: Host answers ICMP echo…" — the title,
    the CIS line and the other benchmarks carry no blue, no violet."""
    from bob import explain
    monkeypatch.setattr(explain, "_benchmark_rows",
                        lambda norm: [("CIS Debian 13", "5.1.21", "Ensure sshd PermitRootLogin is disabled")])
    texts = {"explain.x.title": "Host answers ICMP echo sent with `ping -b`", "explain.x.why": "Why.",
             "explain.x.how": "1. Done."}
    seen = []

    def put(stdscr, curses, row, col, text, attr, has_color, width, tools=False):
        seen.append(text.strip())
    monkeypatch.setattr("bob.tui.fixlog.put_marked", put)
    monkeypatch.setattr(explain, "_init_colors", lambda: False)
    monkeypatch.setattr(explain, "get_cis_ref", lambda norm: "CIS Ubuntu 24.04 — 5.1.20 — sshd")
    monkeypatch.setattr(explain, "profile_notes_for_display", lambda norm, t: [])
    monkeypatch.setattr("bob.tui._keys.complete_escape", lambda s, c, ch: ch)
    explain._detail_screen(_Screen([27]), "x", lambda key, **kw: texts.get(key, key))
    assert seen == []
