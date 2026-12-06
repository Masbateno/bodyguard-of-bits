"""v0.32.0 — mutate.py's stash keeps the file's mode.

`_apply` wrote the stash backup with `write_bytes`, so it carried the umask's
default mode; a run killed mid-mutation was then recovered from that backup
and the file lost its mode. Measured on 11 November 2026: ci/arm64_smoke.sh
came back 0644 after a kill, its executable bit gone. The stash is now written
with copy2 and `_recover_leftovers` (already copy2) restores mode and content.

No mutation guards this file: mutating the mutation harness would bend the
bench that proves every other guard.
"""

from __future__ import annotations

import importlib.util
import pathlib
import sys

spec = importlib.util.spec_from_file_location(
    "bob_mutate", pathlib.Path(__file__).resolve().parents[1] / "scripts" / "mutate.py")
mutate = importlib.util.module_from_spec(spec)
sys.modules.setdefault("bob_mutate", mutate)
spec.loader.exec_module(mutate)


def _setup(tmp_path, monkeypatch):
    root = tmp_path / "tree"
    (root / "ci").mkdir(parents=True)
    target = root / "ci" / "smoke.sh"
    target.write_text("#!/bin/sh\npip install --no-build-isolation .\n")
    target.chmod(0o755)
    monkeypatch.setattr(mutate, "_ROOT", root)
    monkeypatch.setattr(mutate, "_STASH", tmp_path / "stash")
    mut = mutate.Mutation(id="x/y", file="ci/smoke.sh",
                          old="--no-build-isolation ", new="",
                          kills=("t",), reason="r r r r r r")
    return target, mut


def test_the_stash_carries_the_mode(tmp_path, monkeypatch):
    target, mut = _setup(tmp_path, monkeypatch)
    mutate._apply(mut)
    assert (mutate._STASH / "ci" / "smoke.sh").stat().st_mode & 0o777 == 0o755


def test_a_killed_run_recovers_mode_and_content(tmp_path, monkeypatch):
    target, mut = _setup(tmp_path, monkeypatch)
    original = target.read_bytes()
    mutate._apply(mut)                      # killed here: no _restore
    assert target.read_bytes() != original
    mutate._recover_leftovers()
    assert target.read_bytes() == original
    assert target.stat().st_mode & 0o777 == 0o755


def test_restore_keeps_the_mode_too(tmp_path, monkeypatch):
    target, mut = _setup(tmp_path, monkeypatch)
    original = mutate._apply(mut)
    mutate._restore(mut, original)
    assert target.read_bytes() == original
    assert target.stat().st_mode & 0o777 == 0o755


def test_each_tree_has_its_own_stash(tmp_path):
    """v0.49.0 (6 December 2026) — one stash for every tree let a run on the
    real tree "recover" a copy's backup over its own bob/fixes.py."""
    one, other = tmp_path / "one", tmp_path / "other"
    assert mutate._stash_for(one) != mutate._stash_for(other)
    assert mutate._stash_for(one) == mutate._stash_for(tmp_path / "x" / ".." / "one")


def test_a_run_never_recovers_another_tree_s_backup(tmp_path, monkeypatch):
    target, mut = _setup(tmp_path, monkeypatch)
    monkeypatch.setattr(mutate.tempfile, "gettempdir", lambda: str(tmp_path))   # not the real /tmp
    monkeypatch.setattr(mutate, "_STASH", mutate._stash_for(tmp_path / "tree"))
    original = mutate._apply(mut)               # a run on this tree, mutating
    try:
        other = tmp_path / "copy"
        (other / "ci").mkdir(parents=True)
        (other / "ci" / "smoke.sh").write_text("the copy's own\n")
        monkeypatch.setattr(mutate, "_ROOT", other)
        monkeypatch.setattr(mutate, "_STASH", mutate._stash_for(other))
        mutate._recover_leftovers()             # a run starting on the copy
        assert (other / "ci" / "smoke.sh").read_text() == "the copy's own\n"
    finally:
        monkeypatch.setattr(mutate, "_ROOT", tmp_path / "tree")
        monkeypatch.setattr(mutate, "_STASH", mutate._stash_for(tmp_path / "tree"))
        mutate._restore(mut, original)


def test_a_second_run_on_the_same_tree_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(mutate, "_STASH", tmp_path / "stash")
    first = mutate._lock_tree()
    try:
        assert first is not None and mutate._lock_tree() is None
    finally:
        first.close()
    again = mutate._lock_tree()                 # the first one ended: free again
    assert again is not None
    again.close()
