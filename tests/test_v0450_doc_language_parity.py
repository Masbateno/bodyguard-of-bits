"""v0.45.0 (B-056) — every document has its other language.

Rule set by the user on 26 November 2026: "il faut une parité de langues de
l'ensemble de la doc". Measured that day: only ``DISTRO_MATRIX.md`` and
``SNAPSHOT.md`` lacked a French version. Decided on 29 November 2026:
DISTRO_MATRIX is translated; SNAPSHOT is a working map of the code, rewritten at
every release, not documentation in the strict sense, and stays in English only.

This guard fails on any new document at the repository root or under
``DOCUMENTS/`` that arrives in one language only, and on an exemption that no
longer names a real file (an exemption must not outlive its document).
Gitignored working notes (``*.local.md``) are not documents.
"""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

#: English-only on purpose, with the reason.
_ENGLISH_ONLY = {
    "DOCUMENTS/SNAPSHOT.md": "a working map of the code, decided on 29 November 2026",
    "CLAUDE.md": "guidance for Claude Code, not documentation; English only, decided on 3 December 2026",
}


def _documents():
    for folder in (ROOT, ROOT / "DOCUMENTS"):
        for path in sorted(folder.glob("*.md")):
            if not path.name.endswith(".local.md"):
                yield path.relative_to(ROOT).as_posix()


def test_every_english_document_has_its_french_version():
    docs = set(_documents())
    missing = sorted(d for d in docs
                     if not d.endswith("_FR.md") and d not in _ENGLISH_ONLY
                     and d[:-3] + "_FR.md" not in docs)
    assert not missing, f"no French version: {missing}"


def test_every_french_document_has_its_english_version():
    docs = set(_documents())
    orphans = sorted(d for d in docs if d.endswith("_FR.md") and d[:-6] + ".md" not in docs)
    assert not orphans, f"no English version: {orphans}"


def test_every_exemption_names_a_real_document_without_a_french_one():
    docs = set(_documents())
    for doc in _ENGLISH_ONLY:
        assert doc in docs, f"exemption for a document that does not exist: {doc}"
        assert doc[:-3] + "_FR.md" not in docs, f"{doc} has a French version: drop its exemption"


def test_the_distribution_matrix_links_both_ways():
    en = (ROOT / "DOCUMENTS/DISTRO_MATRIX.md").read_text(encoding="utf-8")
    fr = (ROOT / "DOCUMENTS/DISTRO_MATRIX_FR.md").read_text(encoding="utf-8")
    assert "(DISTRO_MATRIX_FR.md)" in en.splitlines()[0]
    assert "(DISTRO_MATRIX.md)" in fr.splitlines()[0]
