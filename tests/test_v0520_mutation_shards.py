"""0.52.0 — the mutation bench split over four runners, and no guard lost in the split.

Measured on 13 December 2026: one CI job ran the 3651 mutations of 0.51.0 in
33 to 35 minutes, and one runner ran past its 45-minute limit at 3219. The time
is pytest starting once per mutation — about 0.7 s each on 153 of them, and
stopping at the first failure (``-x``) saved 5 % — so the table is split:
``scripts/mutate.py --shard K/N`` runs every N-th mutation from the K-th, and
``tests.yml`` runs slices 1 to 4 side by side.

What a split can break is silent: a slice left out of the matrix, a slice that
overlaps another, or every runner handed the same slice, and a quarter of the
guards is never broken again while the tick stays green. These tests hold the
slices to the whole table, each mutation once, and the CI matrix to every slice.
"""

from __future__ import annotations

import collections
import importlib.util
import re
import subprocess
import sys
from pathlib import Path

import pytest

from tests.mutations import MUTATIONS

ROOT = Path(__file__).resolve().parent.parent


def _bench():
    spec = importlib.util.spec_from_file_location("bob_mutate_bench", ROOT / "scripts" / "mutate.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("n", [1, 2, 3, 4, 5, 7])
def test_the_slices_are_the_whole_table_each_mutation_once(n):
    bench = _bench()
    ids = [m.id for k in range(1, n + 1) for m in bench.shard(MUTATIONS, k, n)]
    assert collections.Counter(ids) == collections.Counter(m.id for m in MUTATIONS)


def test_four_slices_share_the_table_evenly():
    bench = _bench()
    sizes = [len(bench.shard(MUTATIONS, k, 4)) for k in range(1, 5)]
    assert max(sizes) - min(sizes) <= 1, sizes


@pytest.mark.parametrize("spec, expected", [("1/4", (1, 4)), ("4/4", (4, 4)), ("1/1", (1, 1))])
def test_a_slice_is_read(spec, expected):
    assert _bench().parse_shard(spec) == expected


@pytest.mark.parametrize("spec", ["0/4", "5/4", "4", "a/4", "1/0", "-1/4", "1/4/2", "/4", "2/"])
def test_a_slice_out_of_range_is_refused(spec):
    with pytest.raises(ValueError):
        _bench().parse_shard(spec)


def _list(*args: str) -> "subprocess.CompletedProcess[str]":
    return subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "mutate.py"), "--list", *args],
        cwd=ROOT, capture_output=True, text=True, timeout=120,
    )


def test_the_command_line_runs_the_slice_it_is_given():
    """--list writes nothing and takes no lock: it runs even under a bench."""
    proc = _list("--shard", "2/4")
    assert proc.returncode == 0, proc.stderr
    listed = re.findall(r"(?m)^  (\S+)\s+\S+$", proc.stdout)
    assert listed == [m.id for m in MUTATIONS[1::4]]


def test_an_empty_slice_is_no_verdict():
    proc = _list("--only=explain/default-profiles-silent", "--shard", "2/4")
    assert proc.returncode == 2
    assert "this shard is empty" in proc.stderr


def _mutation_job() -> str:
    text = (ROOT / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8")
    body = text[text.index("\n  mutation:\n"):]
    nxt = re.search(r"(?m)^  [\w-]+:\s*$", body[len("\n  mutation:\n"):])
    return body[: len("\n  mutation:\n") + nxt.start()] if nxt else body


def test_the_ci_runs_every_slice_from_1_to_n():
    job = _mutation_job()
    run = re.search(r'run: python3 scripts/mutate\.py --shard "\$SHARD/(\d+)"\n', job)
    assert run, "the mutation job no longer runs a slice of the table"
    n = int(run.group(1))
    matrix = re.search(r"\n        shard: \[([\d, ]+)\]\n", job)
    assert matrix, "the mutation job has no shard matrix"
    assert [int(x) for x in matrix.group(1).split(",")] == list(range(1, n + 1))
    assert "\n          SHARD: ${{ matrix.shard }}\n" in job, (
        "SHARD does not come from the matrix: every runner would run the same slice"
    )
