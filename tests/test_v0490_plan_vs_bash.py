"""v0.49.0 (B-060; asked by the external review, 5 December 2026) — BOB
runs a command it proposes without a shell, as steps it reads itself: what it
runs must be what bash would have run, word for word, or not run at all.

Measured here against the real bash: two fake programs, ``p`` and ``q``, write
the arguments they receive; bash runs the command with only them on its PATH,
and ``fixes.plan`` must give the same steps — or refuse, with its reason.
Found that way, and fixed before the release: a quoted or escaped ``&&``
(``'&&'``, ``"&&"``, ``\\&\\&``) cut the command where bash passes it as an
argument; in double quotes, shlex kept the backslash of ``"\\$"``.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys

import pytest

from bob.fixes import plan

BASH = shutil.which("bash")
pytestmark = pytest.mark.skipif(BASH is None, reason="no bash to compare with")

#: Commands BOB must run exactly as bash would.
SAME = [
    r"p a\ b", r"p a\\b", r"p 'a\b'", r'p "a\b"', r'p "a\"b"', r'p "a\\b"', r"p \'x", """p "it's" """,
    "p '' \"\"", "p '' && q", "p x'' y", "p ''x", "p 'a'\"b\"c",
    "p a&&q b", "p a && q b", "p 'a && b'", "p 'a|b'", r"p a\|b", "p a#b", "p '#x'", r"p \#x",
    r"p \$HOME", "p '$HOME'", r"p \*", "p '*'", r"p \~", r"p a\{b,c\}", "p '[ab]'", r"p \[ab\]",
    "p 'a\nb'",
    # External review n° 2 (6 December 2026), measured: braces that are no
    # list; "!", an assignment or a reserved word as an argument; a step
    # written twice; a backslash-newline kept in single quotes, or escaped.
    r"p {a{b}c}", r"p x{a\,b}", "p a{}b", "p ! q", "p !x", "p VAR=value", "p time", "p if",
    "p a && p a && q b", 'p "a\\\\\nb"', "p 'a\\\nb'",
    "p --opt=value", "p -c '%U %a %n' /x", "p   spaced    out  ", "p\tx",
    # BOB's own commands, as it writes them.
    "p -i -E '/^[[:space:]]*([Mm][Aa][Pp] [Tt][Oo] [Gg][Uu][Ee][Ss][Tt])[[:space:]]*=/d' /etc/samba/smb.conf"
    " && q -i '/^\\[global\\]/a map to guest = never' /etc/samba/smb.conf",
    "p inspect --format '{{.HostConfig.Privileged}}' c1", "p inspect --format '{{json .Mounts}}' c1",
    "p '/usr/local/bin/bob bench suid' && q /usr/local/bin/b",
]

#: Commands BOB does not run, and why — whatever bash would have made of them.
REFUSED = [
    ("p '&&' q", "quoting"), ('p "&&" q', "quoting"), (r"p \&\& q", "quoting"), ("p '&' q", "quoting"),
    (r'p "\$HOME"', "quoting"), (r'p "\`id\`"', "quoting"), ("p a\\", "quoting"),
    ("p 'unterminated", "quoting"), ('p "unterminated', "quoting"),
    ("p # c", "shell"), ("p a\\\nb", "shell"), ("p a\nq b", "shell"),
    ("p a &&", "shell"), ("&& p", "shell"), ("p a && && q", "shell"), ("p a | q", "shell"), ("p a; q", "shell"),
    ('p "$HOME"', "expansion"), ("p *", "expansion"), ("p [ab]", "expansion"), ("p a{b,c}", "expansion"),
    ("p ~", "expansion"), ("p x=~/a", "expansion"),
    # External review n° 2 (6 December 2026), measured: a nested brace list;
    # a backslash-newline in double quotes (bash joins the lines; refused);
    # a first word bash reads itself — an assignment, a reserved word, a builtin.
    ("p {a{b},c}", "expansion"), ("p {a,{b,c}}", "expansion"), ('p "a\\\nb"', "quoting"),
    ('p "a\\\nb" && q', "quoting"), ("VAR=value p", "shell"), ("A=1 B=2 p x", "shell"),
    ("p a && VAR=1 q", "shell"), ("! p", "shell"), ("p a && ! q", "shell"), ("time p", "shell"),
    ("exec p", "shell"), ("coproc p", "shell"), ("if p", "shell"), ("[[ a ]]", "shell"), ("echo a", "shell"),
]


@pytest.fixture
def bash_argv(tmp_path):
    """The steps bash runs for a command: what p and q received, in order."""
    out = tmp_path / "argv.jsonl"
    for name in ("p", "q"):
        prog = tmp_path / name
        prog.write_text(f"#!{sys.executable}\nimport json, os, sys\n"
                        f"open({str(out)!r}, 'a').write(json.dumps([os.path.basename(sys.argv[0])] + sys.argv[1:]) + '\\n')\n")
        prog.chmod(0o755)

    def run(cmd):
        out.unlink(missing_ok=True)
        subprocess.run([BASH, "-c", cmd], env={"PATH": str(tmp_path), "HOME": "/nonexistent"},
                       capture_output=True, timeout=20)
        return [json.loads(line) for line in out.read_text().splitlines()] if out.exists() else []
    return run


@pytest.mark.parametrize("cmd", SAME)
def test_bob_runs_what_bash_would_run(cmd, bash_argv):
    steps, why = plan(cmd)
    assert why == "" and steps == bash_argv(cmd)


@pytest.mark.parametrize("cmd, why", REFUSED)
def test_what_bob_cannot_read_as_bash_does_is_not_run(cmd, why):
    assert plan(cmd) == ([], why)


@pytest.mark.parametrize("cmd", [c for c, _w in REFUSED] + SAME)
def test_whatever_bob_runs_is_bash_s_reading(cmd, bash_argv):
    """The invariant itself, over every case: accepted means bash's words."""
    steps, why = plan(cmd)
    if not why:
        assert steps == bash_argv(cmd)
