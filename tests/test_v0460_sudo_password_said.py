"""v0.46.0 — which password sudo asks for is its rules', not always yours.

Measured on the real openSUSE Leap 16.0 (4 December 2026): ``Defaults
targetpw`` with ``ALL ALL=(ALL) ALL`` — an account outside wheel gives root's
password (``[sudo] password for root:``, seen through the r key); wheel's
members give their own (sudo-policy-wheel-auth-self). BOB said "sudo asks for
your password" before --fix --apply and on the screen that relaunches with
root.
"""

from __future__ import annotations

import pytest

from bob import i18n


@pytest.fixture(params=["en", "fr"])
def lang(request):
    before = i18n.current_lang()
    i18n.init(request.param)
    yield request.param
    i18n.init(before)


@pytest.mark.parametrize("key", ["fixes.sudo_once", "screen_help.needs_root.body"])
def test_root_s_password_is_named_as_possible(lang, key):
    text = i18n.t(key)
    assert "root" in text and "openSUSE" in text
    assert ("your password" if lang == "en" else "votre mot de passe") not in text
