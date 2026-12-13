"""v0.52.0 — the scope of a run, for a gate and for a script (B-086, B-087).

From a review of the audit engine (13 December 2026), checked in the code:
``--target N`` exited on the score and its uncertainty only, so
``--check=ssh --target=8`` could exit 0 on one domain while the history
marked the same run partial. Decided with the user the same day: a target
needs a full audit, refused with --check or --skip before anything runs;
and the JSON says the run's scope in one field.
"""

from __future__ import annotations

import pytest

from bob.cli import CLIError, parse_args
from bob.json_output import SCHEMA_V3_REQUIRED_KEYS, build_json_data
from bob.runner import _ALL_SECTIONS
from tests.test_json_schema_v2 import _make_sys_info, engine_clean, minimal_args  # noqa: F401 — fixtures


@pytest.mark.parametrize("argv", [
    ["--check=ssh", "--target=8"],
    ["--target", "8", "--check", "ssh,hardening"],
    ["--skip=clamav", "--target=6"],
])
def test_a_target_on_part_of_the_host_is_refused(argv):
    with pytest.raises(CLIError, match="--target needs a full audit"):
        parse_args(argv)


@pytest.mark.parametrize("argv", [["--target=8"], ["--check=ssh"], ["--skip=clamav"],
                                  ["--target=8", "--profile=desktop"]])
def test_each_alone_and_a_profile_stay_accepted(argv):
    parse_args(argv)


class _Config:
    def __init__(self, check=(), skip=()):
        self.check_only = frozenset(check)
        self.skip_checks = frozenset(skip)
        self.target = 0


_ALL = sorted(_ALL_SECTIONS)


@pytest.mark.parametrize("config, scope", [
    (None, {"partial": False, "check": [], "skip": [], "sections_left_out": []}),
    (_Config(), {"partial": False, "check": [], "skip": [], "sections_left_out": []}),
    (_Config(check={"ssh", "hardening"}),
     {"partial": True, "check": ["hardening", "ssh"], "skip": [],
      "sections_left_out": [x for x in _ALL if x not in ("ssh", "hardening")]}),
    (_Config(skip={"clamav"}), {"partial": True, "check": [], "skip": ["clamav"], "sections_left_out": ["clamav"]}),
    # a filter is a prefix: "kernel" takes out both kernel sections, by their names
    (_Config(skip={"kernel"}),
     {"partial": True, "check": [], "skip": ["kernel"], "sections_left_out": ["kernel_hardening", "kernel_modules"]}),
    # a section always read cannot be skipped: the filter is said, the run stays whole
    (_Config(skip={"ports"}), {"partial": False, "check": [], "skip": ["ports"], "sections_left_out": []}),
    # … unless its name is also a prefix: --skip=firewall leaves out firewall_iptables
    (_Config(skip={"firewall"}),
     {"partial": True, "check": [], "skip": ["firewall"], "sections_left_out": ["firewall_iptables"]}),
])
def test_the_json_says_the_run_s_scope(engine_clean, minimal_args, config, scope):  # noqa: F811
    data = build_json_data(engine=engine_clean, full=False, schema_version="3", config=config, **minimal_args)
    assert "scope" in SCHEMA_V3_REQUIRED_KEYS
    assert data["scope"] == scope


@pytest.mark.parametrize("tok, left", [("firewall", "firewall_iptables"), ("services", "services_health"),
                                       ("docker", "docker_hardening")])
def test_a_skip_of_a_section_always_read_names_what_it_still_leaves_out(capsys, tok, left):
    """It said "has no effect (always-on section)" while the run left out a section."""
    from bob.cli import AuditConfig
    from bob.runner import sections_run, validate_check_filters
    config = AuditConfig(skip_checks=frozenset({tok}))
    assert validate_check_filters(config) is None
    err = capsys.readouterr().err
    assert left not in sections_run(config, None)
    assert left in err and "no effect" not in err


def test_a_skip_that_truly_does_nothing_still_says_so(capsys):
    from bob.cli import AuditConfig
    from bob.runner import validate_check_filters
    assert validate_check_filters(AuditConfig(skip_checks=frozenset({"ports"}))) is None
    assert "no effect" in capsys.readouterr().err


def test_the_baseline_keeps_whether_the_run_was_narrowed(tmp_path):
    import inspect
    from bob import __main__ as main, watch
    from bob.compare import AuditBaseline, load_baseline, save_baseline
    path = tmp_path / "last_baseline.json"
    for partial in (True, False):
        save_baseline(AuditBaseline(timestamp="2026-12-13T10:00:00+00:00", score=7, alert_count=0, warn_count=0,
                                    partial=partial), path)
        assert load_baseline(path).partial is partial
    path.write_text('{"timestamp": "2026-12-13T10:00:00+00:00", "score": 7, "alert_count": 0, "warn_count": 0}')
    assert load_baseline(path).partial is None            # written before the field: unknown
    for caller in (main, watch):
        assert "partial=bool(sections_left_out(config))" in inspect.getsource(caller)
