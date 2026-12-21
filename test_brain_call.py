#!/usr/bin/env python3
"""Tests for the Reconvault brain call helper."""

import json
import os
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

sys.path.insert(0, os.path.dirname(__file__))

import main  # noqa: E402


class _Stub:
    def __init__(self, status=200, body=None, delay=0.0):
        self.status, self.delay = status, delay
        self.body = body if body is not None else {"ok": True, "suggestion": "scan more"}
        self.seen = []
        stub = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("Content-Length", 0))
                stub.seen.append({"auth": self.headers.get("Authorization"),
                                  "body": json.loads(self.rfile.read(n) or b"{}")})
                time.sleep(stub.delay)
                raw = stub.body if isinstance(stub.body, bytes) else json.dumps(stub.body).encode()
                try:
                    self.send_response(stub.status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                except OSError:
                    pass

            def log_message(self, *a):
                pass

        self.srv = HTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_port}/brain"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


@pytest.fixture
def stub(monkeypatch):
    made = []

    def make(**kw):
        s = _Stub(**kw)
        made.append(s)
        monkeypatch.setenv("RECON_BRAIN_URL", s.url)
        monkeypatch.setenv("RECON_BRAIN_TOKEN", "tok123")
        return s

    yield make
    for s in made:
        s.close()


SUMMARY = {"targets": [{"host": "a.example.com", "age_days": 9, "flags": ["stale"]}]}


def test_summary_is_bounded():
    now = datetime(2026, 12, 21, tzinfo=timezone.utc)
    targets = [{"host": "h%d.example.com" % i, "age_days": i, "flags": ["f" * 500] * 50,
                "email": "member@pii.test"} for i in range(200)]
    targets.append({"host": "x" * 1000, "completed_at": "2026-12-01T00:00:00Z"})
    out = main.build_brain_summary(targets, now)
    assert len(out["targets"]) == main.BRAIN_SUMMARY_MAX_TARGETS
    t = out["targets"][0]
    assert set(t) == {"host", "age_days", "flags"}
    assert all(len(f) <= 40 for f in t["flags"]) and len(t["flags"]) <= 8
    assert "member@pii.test" not in json.dumps(out)
    big = main.build_brain_summary([{"host": "x" * 1000, "completed_at": "2026-12-01T00:00:00Z"}], now)
    assert len(big["targets"][0]["host"]) <= main.BRAIN_SUMMARY_MAX_STR
    assert big["targets"][0]["age_days"] == 20


def test_call_returns_suggestion_on_200(stub):
    s = stub()
    r = main.brain_suggest_call(SUMMARY)
    assert r["suggestion"] == "scan more"
    assert s.seen[0]["body"] == SUMMARY


def test_call_returns_none_on_401(stub):
    stub(status=401, body={"ok": False})
    assert main.brain_suggest_call(SUMMARY) is None


def test_call_returns_none_when_ok_false(stub):
    stub(body={"ok": False, "suggestion": "x"})
    assert main.brain_suggest_call(SUMMARY) is None


def test_call_returns_none_on_invalid_json(stub):
    stub(body=b"not json")
    assert main.brain_suggest_call(SUMMARY) is None


def test_call_returns_none_on_timeout(stub, monkeypatch):
    monkeypatch.setattr(main, "BRAIN_CALL_TIMEOUT", 0.3)
    stub(delay=1.5)
    assert main.brain_suggest_call(SUMMARY) is None


def test_call_returns_none_on_connection_refused(monkeypatch):
    monkeypatch.setenv("RECON_BRAIN_URL", "http://127.0.0.1:1/brain")
    assert main.brain_suggest_call(SUMMARY) is None


def test_call_returns_none_when_unconfigured(monkeypatch):
    monkeypatch.delenv("RECON_BRAIN_URL", raising=False)
    monkeypatch.setattr(main, "get_config", lambda: {})
    assert main.brain_suggest_call(SUMMARY) is None


def test_call_sends_bearer_header(stub):
    s = stub()
    main.brain_suggest_call(SUMMARY)
    assert s.seen[0]["auth"] == "Bearer tok123"


def test_call_returns_none_when_get_config_raises(monkeypatch):
    monkeypatch.delenv("RECON_BRAIN_URL", raising=False)

    def boom():
        raise RuntimeError("corrupt config")

    monkeypatch.setattr(main, "get_config", boom)
    assert main.brain_suggest_call(SUMMARY) is None
