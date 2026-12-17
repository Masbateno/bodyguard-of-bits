"""v0.53.0 (B-096) — a webhook that answers with a redirect was not delivered.

Measured on Python 3.12.3 against a local server (13 December 2026): on a 302
or 303 urllib followed with a GET that carries no body, and BOB returned that
other address's 200 as a delivered message. The payload had reached only the
server that answered "go elsewhere". On 307 and 308 urllib refuses a POST, so
nothing was ever re-sent (the outside review's "https then plain http exposes
the payload" did not hold). Now no redirect is followed, and it is said.

A real HTTP server on 127.0.0.1 answers: the transport is what is under test.
"""

from __future__ import annotations

import http.server
import threading

import pytest

from bob import webhook


class _Server:
    def __init__(self):
        self.seen: "list[tuple[str, str, int]]" = []
        self.location = "http://127.0.0.1:9/elsewhere"
        seen, outer = self.seen, self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                seen.append(("POST", self.path, len(body)))
                code = int(self.path.strip("/").split("/")[0] or 200)
                self.send_response(code)
                if 300 <= code < 400:
                    self.send_header("Location", outer.location)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_GET(self):
                seen.append(("GET", self.path, 0))
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

        self.httpd = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def url(self, code: int) -> str:
        return f"http://127.0.0.1:{self.port}/{code}"

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def server(monkeypatch):
    monkeypatch.setenv("BOB_WEBHOOK_ALLOW_INSECURE", "1")   # a local http server
    monkeypatch.delenv("http_proxy", raising=False)
    monkeypatch.delenv("HTTP_PROXY", raising=False)
    s = _Server()
    yield s
    s.close()


@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
def test_a_redirect_is_not_followed_and_is_said(server, code):
    with pytest.raises(webhook.WebhookError) as caught:
        webhook.test_webhook(server.url(code))
    said = str(caught.value)
    assert f"HTTP {code}" in said and "(http://127.0.0.1:9)" in said
    assert "not delivered" in said
    assert [s[0] for s in server.seen] == ["POST"], f"BOB went on after the redirect: {server.seen}"


@pytest.mark.parametrize("location, said", [
    ("https://hooks.example.invalid/sign?token=s3cret#x", "(https://hooks.example.invalid)"),
    ("https://user:s3cret@[2001:db8::1]:8443/s3cret", "(https://[2001:db8::1]:8443)"),
    ("/s3cret/landed?k=s3cret", "(http://127.0.0.1:{port})"),
    ("", "(?)"),
])
def test_a_redirect_s_destination_is_said_without_its_path(server, location, said):
    """Outside review (14 December 2026): a redirect may carry a token in its
    path or query; only the scheme, host and port are said."""
    server.location = location
    with pytest.raises(webhook.WebhookError) as caught:
        webhook.test_webhook(server.url(302))
    text = str(caught.value)
    assert said.format(port=server.port) in text
    assert "s3cret" not in text


def test_a_plain_200_is_still_delivered(server):
    assert webhook.test_webhook(server.url(200)) == 200
    assert server.seen[0][0] == "POST" and server.seen[0][2] > 0


def test_the_audit_sender_takes_the_same_road():
    """send_webhook and test_webhook both send through _post."""
    import inspect
    for fn in (webhook.send_webhook, webhook.test_webhook):
        src = inspect.getsource(fn)
        assert "_post(req, timeout=timeout)" in src and "urlopen" not in src, fn.__name__
        assert "_http_error(exc, t)" in src, fn.__name__
