"""The reburp client talks to a tiny stub that mimics the Burp REST routes it uses.
Proves available / pull_jwts / send / oast work, and that a dead port reports unavailable."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import jwt_reburp

SAMPLE_JWT = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
              "eyJzdWIiOiJib2IiLCJyb2xlIjoidXNlciJ9.c2lnbmF0dXJlMTIz")


class _Stub(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/api/meta/version"):
            self._send({"version": "1.1.4", "montoya": "ok"})
        elif self.path.startswith("/api/proxy/history"):
            self._send([
                {"id": 7, "url": "http://lab/hs/me", "method": "GET",
                 "request": f"GET /hs/me HTTP/1.1\r\nHost: lab\r\nAuthorization: Bearer {SAMPLE_JWT}\r\n\r\n",
                 "response": "HTTP/1.1 200 OK\r\n\r\n{\"user\":\"bob\"}"},
                {"id": 8, "url": f"http://lab/q?t={SAMPLE_JWT}", "method": "GET",
                 "request": f"GET /q?t={SAMPLE_JWT} HTTP/1.1\r\nHost: lab\r\n\r\n", "response": ""},
            ])
        else:
            self._send({"error": "not found"}, 404)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        if self.path.startswith("/api/http/send"):
            self._send({"status": 200,
                        "request": "GET /none/me HTTP/1.1\r\nHost: t\r\n\r\n",
                        "response": "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                                    "Content-Length: 28\r\n\r\n{\"user\":\"bob\",\"admin\":true}"})
        elif self.path.startswith("/api/collaborator/generate"):
            self._send({"payload": "abc123.oastify.com", "interaction_id": "abc123",
                        "secret_key": "SECRET1"})
        else:
            self._send({"error": "not found"}, 404)


@pytest.fixture()
def stub():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Stub)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}"
    finally:
        srv.shutdown()


def test_available_true_against_stub(stub):
    assert jwt_reburp.available(stub) is True


def test_available_false_on_dead_port():
    assert jwt_reburp.available("http://127.0.0.1:1") is False


def test_pull_jwts_finds_and_dedups(stub):
    hits = jwt_reburp.pull_jwts(stub)
    assert len(hits) == 1, f"expected one de-duplicated token, got {hits}"
    assert hits[0]["token"] == SAMPLE_JWT
    assert "request-header" in hits[0]["where"] or "header" in hits[0]["where"]


def test_send_parses_response(stub):
    r = jwt_reburp.send(stub, {"url": "http://t/none/me", "method": "GET",
                               "headers": {"Authorization": "Bearer x"}, "body": ""})
    assert r["status"] == 200
    assert "admin" in r["body"]
    assert not r.get("error")


def test_send_dead_port_soft_fails():
    r = jwt_reburp.send("http://127.0.0.1:1", {"url": "http://t/x", "method": "GET"})
    assert r["status"] == 0 and r.get("error")


def test_oast_returns_payload(stub):
    o = jwt_reburp.oast(stub)
    assert o.get("payload", "").endswith("oastify.com")
    assert o.get("id") == "SECRET1"
