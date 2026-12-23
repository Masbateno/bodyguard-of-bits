"""v0.55.0 — B-110: root reads a system file's content for the screens only for a full-sudo account.

B-107 gated the screens' root *writes* by ``team.full_sudo``; this gates the
*reads*. From the external "manage-config" review (18 December 2026, P1/P2),
verified in the code: ``root_text`` returned the text of any listed system
file with no gate, so an account whose only sudo rule is ``bob`` could display,
through root, a file only root can read — the PBKDF2 hash of
``/etc/grub.d/01_bob_password``, an APT proxy credential. The four served reads
(text, copy list, copy text, copy diff) now refuse unless the account root
measures may run everything as root. The audit does not come here — it reads
files as the account; only ``--manage-config`` asks root for a listed file's
text.

Nothing reads the host: the invoker and the sudo verdict are seams.
"""

from __future__ import annotations

import pytest

from bob import config_files as CF
from bob import i18n
from tests.test_v0450_config_files import (  # noqa: F401 — fixtures
    _english, root, ssh_main, t,
)


@pytest.fixture(autouse=True)
def _invoker(monkeypatch):
    """A limited account behind sudo by default; each test says the verdict."""
    monkeypatch.setattr("bob.sysinfo.invoking_user_name", lambda: "lea")
    monkeypatch.setattr("bob.team.full_sudo", lambda account, **k: False)


def _full(monkeypatch, verdict=True):
    monkeypatch.setattr("bob.team.full_sudo", lambda account, **k: verdict)


# --- a limited account is refused, each served read -------------------------------------------------

def test_a_limited_account_cannot_read_a_system_file(root, monkeypatch):
    main = ssh_main(root, "Port 22\n")
    with pytest.raises(CF.ConfigError) as exc:
        CF.root_text("ssh", str(main))
    assert exc.value.key == "needs_full_sudo"
    assert exc.value.vars["account"] == "lea"


def test_a_limited_account_cannot_list_copies(root, monkeypatch):
    main = ssh_main(root, "Port 22\n")
    with pytest.raises(CF.ConfigError) as exc:
        CF.root_copies("ssh", str(main))
    assert exc.value.key == "needs_full_sudo"


def test_a_limited_account_cannot_read_a_copy(root, monkeypatch):
    main = ssh_main(root, "Port 22\n")
    with pytest.raises(CF.ConfigError) as exc:
        CF.root_copy_text("ssh", str(main), "whatever")
    assert exc.value.key == "needs_full_sudo"


def test_a_limited_account_cannot_compare_a_copy(root, monkeypatch):
    main = ssh_main(root, "Port 22\n")
    with pytest.raises(CF.ConfigError) as exc:
        CF.root_compare("ssh", str(main), "whatever")
    assert exc.value.key == "needs_full_sudo"


def test_a_limited_account_cannot_see_the_origin(root, monkeypatch):
    # v0.59.0 (B-125) — the origin diff reveals a root-only file's content too.
    main = ssh_main(root, "Port 22\n")
    with pytest.raises(CF.ConfigError) as exc:
        CF.root_origin("ssh", str(main))
    assert exc.value.key == "needs_full_sudo"


def test_unreadable_rules_refuse_the_read_too(root, monkeypatch):
    _full(monkeypatch, None)          # sudo -l could not be read
    main = ssh_main(root, "Port 22\n")
    with pytest.raises(CF.ConfigError) as exc:
        CF.root_text("ssh", str(main))
    assert exc.value.key == "sudo_rules_unreadable"   # v0.55.0 (B-111): "try again", not "you may not"


# --- a full-sudo account reads as before ------------------------------------------------------------

def test_a_full_sudo_account_reads_the_file(root, monkeypatch):
    _full(monkeypatch)
    main = ssh_main(root, "Port 22\n")
    assert CF.root_text("ssh", str(main)) == "Port 22\n"


def test_a_full_sudo_account_lists_copies(root, monkeypatch):
    _full(monkeypatch)
    main = ssh_main(root, "Port 22\n")
    assert CF.root_copies("ssh", str(main)) == []     # none kept yet, but the read is allowed


# --- the message ------------------------------------------------------------------------------------

@pytest.mark.parametrize("lang", ["en", "fr"])
def test_the_refusal_has_a_text_in_both_locales(lang):
    i18n.init(lang)
    msg = i18n.t("config_files.err.needs_full_sudo", account="lea", tool="sudo")
    assert not msg.startswith("[") and "lea" in msg
