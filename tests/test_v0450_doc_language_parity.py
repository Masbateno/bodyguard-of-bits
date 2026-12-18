"""v0.45.0 (B-056) — every document has its other language.

Rule set by the user on 26 November 2026: "il faut une parité de langues de
l'ensemble de la doc". Measured that day: only ``DISTRO_MATRIX.md`` and
``SNAPSHOT.md`` lacked a French version. Decided on 29 November 2026:
DISTRO_MATRIX is translated; SNAPSHOT is a working map of the code, rewritten at
every release, not documentation in the strict sense, and stays in English only.

This guard fails on any new document at the repository root or under
``DOCUMENTS/`` that arrives in one language only, and on an exemption that no
longer names a real file (an exemption must not outlive its document).
Gitignored working notes (``*.local.md``) are not documents, nor is
``CLAUDE.md``: kept on the maintainer's machine, out of the repository since
18 December 2026 (it was English only, exempted, from 3 December 2026) — the
same tree reads it there and not on the CI runner, and the guard says the same
in both.
"""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

#: English-only on purpose, with the reason.
_ENGLISH_ONLY = {
    "DOCUMENTS/SNAPSHOT.md": "a working map of the code, decided on 29 November 2026",
}

#: Not documents: local, never tracked (in .git/info/exclude).
_PRIVATE = {"CLAUDE.md"}


def _documents(root=ROOT):
    for folder in (root, root / "DOCUMENTS"):
        for path in sorted(folder.glob("*.md")):
            if not path.name.endswith(".local.md") and path.name not in _PRIVATE:
                yield path.relative_to(root).as_posix()


def test_a_local_claude_md_is_no_document(tmp_path):
    # v0.54.0 — on the maintainer's machine, not on the runner: the same answer.
    (tmp_path / "DOCUMENTS").mkdir()
    for name in ("CLAUDE.md", "PROTOCOLS.local.md", "README.md", "DOCUMENTS/CI.md"):
        (tmp_path / name).write_text("x\n")
    assert list(_documents(tmp_path)) == ["README.md", "DOCUMENTS/CI.md"]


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
