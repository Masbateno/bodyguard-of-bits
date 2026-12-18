"""v0.54.0 (B-102) — a scheduled audit says who it ran as, in the JSON and the webhook.

Seen in the review of privileged execution (17 December 2026, point P4): a
scheduled audit that stayed root (no usable ``bob-audit`` account) said so on
its error output and in its text report, and in no machine output. Decided
with the user (18 December 2026): an added field is allowed under
``schema_version`` "3" — the frozen contract lets new top-level keys in
(DOCUMENTS/SNAPSHOT.md) — named ``scheduled_run``; the webhook carries it too,
the generic payload as the JSON does, Slack's in a line.

Nothing reaches the network: ``_post`` is the test's own.
"""

from __future__ import annotations

import inspect
import json

import pytest

from bob import audit_account as A
from bob import i18n, webhook
from bob.json_output import SCHEMA_V3_REQUIRED_KEYS, build_json_data
from tests.test_json_schema_v2 import _make_sys_info, engine_clean, minimal_args  # noqa: F401 — fixtures
from tests.test_webhook import _SYS_INFO, _VERSION, _make_engine

AS_ACCOUNT = {"ran_as": "bob-audit"}
STAYED_ROOT = {"ran_as": "root", "why": "absent"}


@pytest.fixture(autouse=True)
def _english():
    before = i18n.current_lang()
    i18n.init("en")
    yield
    i18n.init(before)


# --- what a run is ------------------------------------------------------------------------------

@pytest.mark.parametrize("state, said", [
    (None, None),                                                    # not a scheduled run
    (A.State("ok", (990, 990, [990])), AS_ACCOUNT),
    (A.State("absent"), STAYED_ROOT),
    (A.State("shell"), {"ran_as": "root", "why": "shell"}),
    (A.State("home_state"), {"ran_as": "root", "why": "home_state"}),
])
def test_a_scheduled_run_is_said_as_it_ran(state, said):
    assert A.scheduled_run(state) == said


# --- the JSON -----------------------------------------------------------------------------------

def test_the_field_is_one_of_schema_3_s_keys():
    assert "scheduled_run" in SCHEMA_V3_REQUIRED_KEYS


@pytest.mark.parametrize("given", [None, AS_ACCOUNT, STAYED_ROOT])
def test_the_json_says_who_a_scheduled_audit_ran_as(engine_clean, minimal_args, given):  # noqa: F811
    data = build_json_data(engine=engine_clean, full=False, schema_version="3",
                           scheduled_run=given, **minimal_args)
    assert data["scheduled_run"] == given
    assert data["schema_version"] == "3"


def test_none_given_the_json_says_null(engine_clean, minimal_args):  # noqa: F811
    data = build_json_data(engine=engine_clean, full=False, schema_version="3", **minimal_args)
    assert "scheduled_run" in data and data["scheduled_run"] is None


# --- the webhook --------------------------------------------------------------------------------

@pytest.fixture
def sent(monkeypatch):
    """What send_webhook POSTs, decoded; nothing leaves the machine."""
    bodies = []

    class _Response:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def _post(req, timeout):
        bodies.append(json.loads(req.data.decode("utf-8")))
        return _Response()
    monkeypatch.setattr(webhook, "_post", _post)
    return bodies


@pytest.mark.parametrize("given", [None, AS_ACCOUNT, STAYED_ROOT])
def test_the_generic_payload_carries_it(sent, given):
    webhook.send_webhook("https://hook.example.invalid/x", _make_engine(), _SYS_INFO, _VERSION,
                         fmt="generic", scheduled_run=given)
    assert sent[0]["scheduled_run"] == given


def test_slack_says_an_audit_that_stayed_root_and_why(sent):
    webhook.send_webhook("https://hooks.slack.com/services/T/B/x", _make_engine(alerts=1), _SYS_INFO, _VERSION,
                         fmt="slack", scheduled_run=STAYED_ROOT)
    summary = sent[0]["attachments"][0]["text"]
    lines = summary.split("\n")
    assert lines[-1] == "⚠️  " + A.said_as_root("absent", i18n.t)
    assert "ran as root: the account bob-audit does not exist" in lines[-1]
    assert "scheduled_run" not in sent[0]


@pytest.mark.parametrize("given", [None, AS_ACCOUNT])
def test_slack_says_nothing_of_a_run_that_did_not_stay_root(sent, given):
    webhook.send_webhook("https://hooks.slack.com/services/T/B/x", _make_engine(), _SYS_INFO, _VERSION,
                         fmt="slack", scheduled_run=given)
    assert "⚠️" not in sent[0]["attachments"][0]["text"]
    assert "root" not in sent[0]["attachments"][0]["text"]


def test_slack_s_line_is_escaped():
    payload = webhook.build_slack_payload(_make_engine(), _SYS_INFO, _VERSION, as_root="<!channel> & co")
    assert payload["attachments"][0]["text"].endswith("⚠️  &lt;!channel&gt; &amp; co")


# --- the audit's wiring -------------------------------------------------------------------------

def test_the_audit_hands_what_it_measured_to_the_json_and_the_webhook():
    from bob import __main__ as main
    src = inspect.getsource(main._run)
    measured = src.index("_account = audit_account.for_this_run(_identity)")
    assert src.index("_scheduled_run = audit_account.scheduled_run(_account)") > measured
    webhook_arg = "\n                        scheduled_run=_scheduled_run,\n                    )"
    json_arg = "\n                scheduled_run=_scheduled_run,\n            )"
    assert src.count(webhook_arg) == 1 and src.count(json_arg) == 1
    assert src.index("_status = send_webhook(") < src.index(webhook_arg)
    assert src.index("data = build_json_data(") < src.index(json_arg)
