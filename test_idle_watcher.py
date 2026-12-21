#!/usr/bin/env python3
"""Tests for Reconvault idle detection (recon_is_idle, IdleCounter)."""

import os
import sys
import threading
from collections import deque

sys.path.insert(0, os.path.dirname(__file__))

import main  # noqa: E402
from main import IdleCounter, recon_is_idle  # noqa: E402


def _live_thread():
    stop = threading.Event()
    t = threading.Thread(target=stop.wait, daemon=True)
    t.start()
    return t, stop


def test_idle_true_when_queue_empty_and_nothing_running(monkeypatch):
    monkeypatch.setattr(main, "JOB_QUEUE", deque())
    monkeypatch.setattr(main, "RUNNING_JOBS", {})
    assert recon_is_idle() is True


def test_idle_false_when_a_job_is_running(monkeypatch):
    t, stop = _live_thread()
    try:
        monkeypatch.setattr(main, "JOB_QUEUE", deque())
        monkeypatch.setattr(main, "RUNNING_JOBS", {"example.com": {"thread": t}})
        assert recon_is_idle() is False
    finally:
        stop.set()
        t.join()


def test_idle_false_when_a_job_is_queued(monkeypatch):
    monkeypatch.setattr(main, "JOB_QUEUE", deque([{"domain": "example.com"}]))
    monkeypatch.setattr(main, "RUNNING_JOBS", {})
    assert recon_is_idle() is False


def test_idle_true_when_running_entry_thread_is_dead(monkeypatch):
    t = threading.Thread(target=lambda: None)
    t.start()
    t.join()
    monkeypatch.setattr(main, "JOB_QUEUE", deque())
    monkeypatch.setattr(main, "RUNNING_JOBS", {"example.com": {"thread": t}})
    assert recon_is_idle() is True


def test_counter_resets_on_activity():
    c = IdleCounter()
    assert c.observe(True) == 1 and c.observe(True) == 2
    assert c.observe(False) == 0 and c.observe(True) == 1
