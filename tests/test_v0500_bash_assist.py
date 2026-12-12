"""v0.50.0 (B-077) — the assisted edit of bash's settings: a value checked,
the line written, the text generated (bob/bash_assist.py). Each generated
text is also given to the real bash -n and sh -n, as config_files does."""

from __future__ import annotations

import shutil
import subprocess

import pytest

from bob import bash_assist as A
from bob import bash_knowledge as K

SKEL = """# ~/.bashrc
case $- in
    *i*) ;;
      *) return;;
esac
HISTCONTROL=ignoreboth
shopt -s histappend
HISTSIZE=1000
HISTFILESIZE=2000
if [ -x /usr/bin/lesspipe ]; then
    HISTSIZE=3000
fi
f() {
  umask 077
}
"""


def s(name):
    return K.lookup(name)


@pytest.mark.parametrize("name, value, why", [
    ("HISTSIZE", "5000", None), ("HISTSIZE", "-1", None), ("HISTSIZE", "5k", "not_a_number"),
    ("TMOUT", "900", None), ("TMOUT", "-1", "not_a_number"),
    ("histappend", "ON", None), ("histappend", "yes", "not_onoff"),
    ("umask", "027", None), ("umask", "0077", None), ("umask", "28", "not_octal"), ("umask", "0800", "not_octal"),
    ("ulimit -c", "0", None), ("ulimit -c", "unlimited", None), ("ulimit -c", "-1", "not_core"),
    ("HISTCONTROL", "ignoreboth:erasedups", None), ("HISTCONTROL", "ignoreall", "not_a_choice"),
    ("HISTTIMEFORMAT", "%F %T ", None), ("HISTTIMEFORMAT", "a\nb", "characters"),
    ("EDITOR", "", "empty"), ("PATH", "/bin", "read_only"), ("PROMPT_COMMAND", "x", "read_only"),
])
def test_a_value_typed_is_checked(name, value, why):
    assert A.check_value(s(name), value) == why


@pytest.mark.parametrize("name, value, line", [
    ("HISTSIZE", "5000", "HISTSIZE=5000"),
    ("HISTTIMEFORMAT", "%F %T ", "HISTTIMEFORMAT='%F %T '"),
    ("HISTFILE", "~/.hist file", "HISTFILE=\"$HOME\"/'.hist file'"),
    ("EDITOR", "vim", "export EDITOR=vim"),
    ("histappend", "on", "shopt -s histappend"), ("globstar", "off", "shopt -u globstar"),
    ("noclobber", "on", "set -o noclobber"), ("noclobber", "off", "set +o noclobber"),
    ("umask", "027", "umask 027"), ("ulimit -c", "0", "ulimit -S -c 0"),
])
def test_the_line_written(name, value, line):
    assert A.line_for(s(name), value) == line
    # What BOB writes, BOB reads back as setting it.
    assert K.sets(s(name), line)[0]


def test_only_a_line_alone_at_the_top_counts():
    alone = dict(A.scan(SKEL))
    lines = SKEL.splitlines()
    assert alone[lines.index("HISTSIZE=1000")]
    assert not alone[lines.index("    HISTSIZE=3000")]           # in an if
    assert not alone[lines.index("  umask 077")]                 # in a function
    assert not alone[lines.index("      *) return;;")]
    assert not dict(A.scan("cat <<EOF\nHISTSIZE=1\nEOF\nHISTSIZE=2\n"))[3]    # after a here-document
    assert not dict(A.scan("echo a \\\nHISTSIZE=1\n"))[1]                     # a continued line
    assert not dict(A.scan("[ -n x ] && HISTSIZE=1\n"))[0]


def test_a_value_changed_on_its_line_or_added_at_the_end():
    new = A.generate(SKEL, {"histcontrol": "ignoredups", "tmout": "900"})
    assert "HISTCONTROL=ignoredups\nshopt -s histappend" in new
    assert new.endswith("\n" + A.MARK + "\nTMOUT=900\n")
    assert new.count("HISTCONTROL") == 1


def test_a_line_set_again_later_in_a_block_is_never_changed_in_place():
    # HISTSIZE=1000 is alone, but the if after it sets HISTSIZE again: bash
    # keeps the last value — the new line goes at the end, after both.
    new = A.generate(SKEL, {"histsize": "5000"})
    assert "HISTSIZE=1000\n" in new and "    HISTSIZE=3000\n" in new
    assert new.endswith(A.MARK + "\nHISTSIZE=5000\n")


def test_bob_s_mark_is_used_again():
    once = A.generate(SKEL, {"tmout": "900"})
    twice = A.generate(once, {"globstar": "on"})
    assert twice.count(A.MARK) == 1
    assert twice.endswith(A.MARK + "\nTMOUT=900\nshopt -s globstar\n")
    # A value under the mark is changed there, in place.
    third = A.generate(twice, {"tmout": "600"})
    assert third.endswith(A.MARK + "\nTMOUT=600\nshopt -s globstar\n")


def test_taken_out_only_where_it_stands_alone():
    new = A.generate(SKEL, {"histsize": None, "umask": None})
    assert "HISTSIZE=1000" not in new and "    HISTSIZE=3000" in new and "  umask 077" in new
    assert A.current(s("HISTFILESIZE"), new) == "2000"


def test_every_other_line_is_kept():
    new = A.generate(SKEL, {"histsize": "1000"})
    for line in SKEL.splitlines():
        assert line in new.splitlines()


def test_bob_s_file_is_made_with_its_head_and_a_block_sh_skips():
    new = A.generate("", {"umask": "027", "histappend": "on", "tmout": "900"}, bob_file=True)
    assert new.startswith(A.BOB_HEAD)
    body = new[len(A.BOB_HEAD):]
    assert body == ("umask 027\nTMOUT=900\n" + A.BASH_ONLY_OPEN + "\n    shopt -s histappend\n"
                    + A.BASH_ONLY_CLOSE + "\n")
    again = A.generate(new, {"umask": "077", "cdspell": "on", "histappend": None})
    assert "umask 077\n" in again


def test_bob_s_file_changed_again_keeps_one_block():
    one = A.generate("", {"histappend": "on"}, bob_file=True)
    two = A.generate(one, {"globstar": "on", "histappend": "off", "editor": "vi"}, bob_file=True)
    assert two.count(A.BASH_ONLY_OPEN) == 1
    assert "    shopt -u histappend\n    shopt -s globstar\n" in two
    assert two.index("export EDITOR=vi") < two.index(A.BASH_ONLY_OPEN)
    # Inside BOB's own block, a line counts as at the top.
    assert A.current(s("histappend"), two) == "off"


@pytest.mark.skipif(not (shutil.which("bash") and shutil.which("sh")), reason="bash and sh")
def test_what_bob_writes_is_accepted_by_bash_and_sh(tmp_path):
    every = {x.key: ("on" if x.type == "onoff" else "027" if x.type == "octal" else "0" if x.type in ("core", "number")
                     else "ignoreboth" if x.type == "list" else "%F %T ")
             for x in K.settings() if x.editable}
    for bob_file, shells in ((True, ("sh", "bash")), (False, ("bash",))):
        text = A.generate(SKEL if not bob_file else "", every, bob_file=bob_file)
        path = tmp_path / "f"
        path.write_text(text)
        for sh in shells:
            assert subprocess.run([sh, "-n", str(path)], capture_output=True).returncode == 0, (sh, text)
    # sh runs BOB's file without a word: shopt stays inside bash's block.
    text = A.generate("", every, bob_file=True)
    path.write_text(text)
    done = subprocess.run(["sh", "-c", f". {path}"], capture_output=True, text=True)
    assert done.returncode == 0 and done.stderr == ""


def test_a_setting_bob_never_writes_is_refused():
    with pytest.raises(ValueError):
        A.generate("", {"path": "/bin"})
