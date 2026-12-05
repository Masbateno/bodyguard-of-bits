"""v0.49.0 (B-075, decided by the user, 5 December 2026) — a key's label says
what the key acts on.

Asked by the user: in the journal of ``--fix --apply``, adding a note read
"a add"; it should read "a add note". The labels were reviewed (a table
presented before any change, accepted as it was), and ``n`` and ``d`` — which
serve on many screens — are labelled screen by screen: ``d forget folder``
on --manage-logs's folders (the folder is forgotten, its files kept: "delete"
said the opposite), ``n new job`` on --manage-cron, ``d remove member`` on the
team…
"""

from __future__ import annotations

import importlib
import json
import pkgutil
from pathlib import Path

import pytest

import bob.tui
from bob import i18n
from bob.tui import _keys

_LOCALES = Path(i18n.__file__).parent / "locales"


def _key_sets():
    """Every module-level ``*_KEYS`` tuple of the screens, by name."""
    mods = [importlib.import_module("bob.manage_logs")]
    mods += [importlib.import_module("bob.tui." + m.name) for m in pkgutil.iter_modules(bob.tui.__path__)]
    out = {}
    for mod in mods:
        for name, val in vars(mod).items():
            if name.endswith("KEYS") and isinstance(val, tuple) and val and all(isinstance(x, str) for x in val):
                out[f"{mod.__name__}.{name}"] = val
    return out


@pytest.fixture(autouse=True)
def _english():
    before = i18n.current_lang()
    i18n.init("en")
    yield
    i18n.init(before)


class _Curses:
    KEY_ENTER = 343


def test_a_labelled_key_keeps_its_key_and_resolves_to_its_action():
    job = _keys.labelled(_keys.DELETE, "job")
    assert _keys.resolve(_Curses, ord("d"), (_keys.SELECT, job)) == _keys.DELETE
    assert _keys._glyph(job) == _keys._glyph(_keys.DELETE)
    assert not _keys.conflicts((job, _keys.labelled(_keys.NEW, "job")))
    assert "d delete job" in _keys.footer(i18n.t, (job,))


def test_n_and_d_name_their_object_on_every_screen():
    bare = {name: [a for a in keys if a in (_keys.NEW, _keys.DELETE)] for name, keys in _key_sets().items()}
    assert not {name: acts for name, acts in bare.items() if acts}


def test_the_labels_the_user_asked_for():
    from bob import manage_logs as ml
    from bob.tui import fixlog
    assert "a add note" in _keys.footer(i18n.t, fixlog._FIXENTRY_KEYS, 200)
    assert "d forget folder" in _keys.footer(i18n.t, ml._DIR_KEYS, 200)
    i18n.init("fr")
    assert "a ajouter une note" in _keys.footer(i18n.t, fixlog._FIXENTRY_KEYS, 200)
    assert "d oublier le dossier" in _keys.footer(i18n.t, ml._DIR_KEYS, 200)


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_every_label_a_screen_announces_exists(lang):
    keys = json.loads((_LOCALES / f"{lang}.json").read_text(encoding="utf-8"))["tui"]["keys"]
    missing = sorted({_keys._label_key(a).rsplit(".", 1)[-1]
                      for ks in _key_sets().values() for a in ks
                      if not _keys._pick_count(a)} - set(keys))
    assert not missing
