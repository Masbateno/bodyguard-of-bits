"""v0.53.0 (B-092) — actions that cannot run together are refused, not dropped.

bob/__main__.py serves the first standalone action it finds and returns. The
parser listed six exclusive modes only: measured on 0.52.0, --manage-config
--json, --history --json, --manage-services --fix, --bob-tui --diff and four
more pairs were accepted — one ran, the other was dropped, exit code 0. A
script asking for JSON got a screen; one gating on --target got 0.
"""

from __future__ import annotations

import inspect
import itertools
import re

import pytest

from bob import __main__ as M
from bob import cli
from bob.cli import CLIError, parse_args

#: One spelling of each action that runs alone.
STANDALONE = {
    "--explain": ["--explain", "ssh.password_auth"],
    "--history": ["--history"],
    "--fix-journal": ["--fix-journal"],
    "--team": ["--team", "list"],
    "--log-max-size": ["--log-max-size=50M"],
    "--manage-config": ["--manage-config"],
    "--manage-services": ["--manage-services"],
    "--manage-team": ["--manage-team"],
    "--bob-tui": ["--bob-tui"],
    "--journals": ["--journals"],
    "--team-journal": ["--team-journal"],
    "--check=list": ["--check=list"],
    "--ignore": ["--ignore=ssh.password_auth"],
    "--reconfigure": ["--reconfigure"],
    "--test-email": ["--test-email"],
    "--test-webhook": ["--test-webhook"],
    "--install-completion": ["--install-completion"],
    "--reset-baseline": ["--reset-baseline"],
    "--manage-logs": ["--manage-logs"],
    "--install-cron": ["--install-cron"],
    "--manage-cron": ["--manage-cron"],
}
AUDIT_MODES = {"--fix": ["--fix"], "--watch": ["--watch"], "--diff": ["--diff"]}
AUDIT_ONLY = {"--json": ["--json"], "--format=csv": ["--format=csv"], "--format=markdown": ["--format=markdown"],
              "--html": ["--html"], "--target": ["--target=8"], "--check": ["--check=ssh"],
              "--skip": ["--skip=clamav"]}


def _refused(argv) -> str:
    with pytest.raises(CLIError) as caught:
        parse_args(argv)
    return str(caught.value)


@pytest.mark.parametrize("a,b", [p for p in itertools.combinations({**STANDALONE, **AUDIT_MODES}, 2)
                                 if {p[0], p[1]} != {"--ignore", "--unignore"}])
def test_two_actions_are_refused(a, b):
    both = {**STANDALONE, **AUDIT_MODES}
    said = _refused(both[a] + both[b])
    assert a.split("=")[0] in said or "mutually exclusive" in said, said


@pytest.mark.parametrize("action", sorted(STANDALONE))
@pytest.mark.parametrize("option", sorted(AUDIT_ONLY))
def test_an_action_without_an_audit_refuses_what_only_an_audit_reads(action, option):
    if action == "--check=list" and option in ("--check", "--skip"):
        pytest.skip("--check=list is itself a --check")
    said = _refused(STANDALONE[action] + AUDIT_ONLY[option])
    assert "runs no audit" in said or "Incompatible" in said or "incompatible" in said, said


@pytest.mark.parametrize("argv", [
    ["--check=list"], ["--check=list", "--french"], ["--explain", "ssh.password_auth", "--french"],
    ["--diff", "--json"], ["--fix"], ["--json"], ["--bob-tui=services"], ["--manage-logs", "--output-dir=/tmp"],
    ["--ignore=ssh.password_auth"], ["--check=ssh", "--json"], ["--test-webhook", "--webhook=https://example.invalid/x"],
    ["--target=8"], ["--skip=clamav", "--json"],
])
def test_what_runs_alone_or_with_an_audit_is_still_accepted(argv):
    parse_args(argv)


def test_every_action_main_serves_before_an_audit_is_in_the_group():
    """An action added to __main__ later, and not to the group, would be
    dropped again beside another: each early branch must be listed."""
    run = inspect.getsource(M._run)
    head = run[run.index("if config.show_help:"):run.index("if config.lang not in")]
    served = set(re.findall(r"(?m)^    if config\.(\w+)", head)) - {"show_help"}
    group = inspect.getsource(cli.parse_args)
    group = group[group.index("standalone = ["):group.index("exclusive_modes = standalone")]
    listed = set(re.findall(r"config\.(\w+)", group))
    assert served <= listed, f"served by __main__ before any audit, not in the group: {sorted(served - listed)}"
