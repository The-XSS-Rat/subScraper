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


# ---------------- Task 5: idle watcher decision tick ----------------

import pytest  # noqa: E402

OLD_TS = "2000-01-01T00:00:00+00:00"  # always past any freshness window


def _ctx(cfg, rate_limiter=None, idle_counter=None):
    return main.IdleWatcherContext(
        config=cfg,
        rate_limiter=rate_limiter if rate_limiter is not None else main.RescanRateLimiter(100),
        idle_counter=idle_counter if idle_counter is not None else main.IdleCounter(),
    )


def _base_setup(monkeypatch, max_jobs):
    """Idle, one stale target, and clean job/pending state."""
    monkeypatch.setattr(main, "MAX_RUNNING_JOBS", max_jobs)
    monkeypatch.setattr(main, "PENDING_RESCANS", {})
    monkeypatch.setattr(main, "RUNNING_JOBS", {})
    monkeypatch.setattr(main, "JOB_QUEUE", deque())
    monkeypatch.setattr(main, "recon_is_idle", lambda: True)
    monkeypatch.setattr(main, "max_completed_at_by_domain", lambda: {"stale.com": OLD_TS})


def _record_force_rescan(monkeypatch, *, running=False):
    """Stub force_rescan; when running=True it mimics a job that stays active."""
    calls = []

    def fake(domain):
        calls.append(domain)
        if running:
            main.RUNNING_JOBS[domain] = {"domain": domain}
        return True, "queued"

    monkeypatch.setattr(main, "force_rescan", fake)
    monkeypatch.setattr(main, "snapshot_target", lambda d: {"snap": d})
    return calls


def test_tick_rescans_when_idle_stale_and_slot(monkeypatch):
    _base_setup(monkeypatch, max_jobs=2)
    calls = _record_force_rescan(monkeypatch)
    cfg = {"idle_rescan_enabled": True, "idle_confirm_polls": 1, "idle_rescan_freshness_days": 7}
    assert main.idle_watcher_tick(_ctx(cfg)) == "stale.com"
    assert calls == ["stale.com"]
    assert main.PENDING_RESCANS == {"stale.com": {"snap": "stale.com"}}


def test_tick_noop_single_slot(monkeypatch):
    _base_setup(monkeypatch, max_jobs=1)
    calls = _record_force_rescan(monkeypatch)
    cfg = {"idle_rescan_enabled": True, "idle_confirm_polls": 1}
    assert main.idle_watcher_tick(_ctx(cfg)) is None
    assert calls == []
    assert main.PENDING_RESCANS == {}


def test_tick_noop_until_confirm_polls(monkeypatch):
    _base_setup(monkeypatch, max_jobs=2)
    calls = _record_force_rescan(monkeypatch)
    # A member job appears on the 3rd poll, resetting the idle streak.
    idles = iter([True, True, False, True, True])
    monkeypatch.setattr(main, "recon_is_idle", lambda: next(idles))
    cfg = {"idle_rescan_enabled": True, "idle_confirm_polls": 3}
    ctx = _ctx(cfg)
    assert [main.idle_watcher_tick(ctx) for _ in range(5)] == [None, None, None, None, None]
    assert calls == []
    assert main.PENDING_RESCANS == {}


def test_tick_respects_rate_limit(monkeypatch):
    _base_setup(monkeypatch, max_jobs=2)
    # force_rescan does not keep the domain active, so each pending entry is
    # reconciled on the next tick, freeing the single-pending gate.
    calls = _record_force_rescan(monkeypatch, running=False)
    monkeypatch.setattr(main, "diff_snapshots", lambda b, a: {"diff": True})
    recorded = []
    monkeypatch.setattr(main, "record_rescan_change", lambda d, c, w: recorded.append(d))
    cfg = {"idle_rescan_enabled": True, "idle_confirm_polls": 1, "idle_rescan_max_per_hour": 2}
    ctx = _ctx(cfg, rate_limiter=main.RescanRateLimiter(2))
    results = [main.idle_watcher_tick(ctx) for _ in range(3)]
    assert results == ["stale.com", "stale.com", None]
    assert calls == ["stale.com", "stale.com"]  # third blocked by the hourly cap


def test_tick_disabled_flag(monkeypatch):
    _base_setup(monkeypatch, max_jobs=2)
    calls = _record_force_rescan(monkeypatch)
    cfg = {"idle_rescan_enabled": False, "idle_confirm_polls": 1}
    ctx = _ctx(cfg)
    assert [main.idle_watcher_tick(ctx) for _ in range(3)] == [None, None, None]
    assert calls == []
    assert main.PENDING_RESCANS == {}


def test_tick_reconciles_completed_rescan(monkeypatch):
    _base_setup(monkeypatch, max_jobs=2)
    # done.com was re-scanned earlier and is no longer running or queued.
    monkeypatch.setattr(main, "PENDING_RESCANS", {"done.com": {"before": 1}})
    monkeypatch.setattr(main, "snapshot_target", lambda d: {"after": 2})
    diff_args = {}
    monkeypatch.setattr(main, "diff_snapshots",
                        lambda b, a: diff_args.update(before=b, after=a) or {"delta": True})
    recorded = []
    monkeypatch.setattr(main, "record_rescan_change",
                        lambda d, c, w: recorded.append((d, c)))
    # Disabled so the decision phase is a no-op; reconcile must still run.
    cfg = {"idle_rescan_enabled": False}
    assert main.idle_watcher_tick(_ctx(cfg)) is None
    assert main.PENDING_RESCANS == {}
    assert diff_args == {"before": {"before": 1}, "after": {"after": 2}}
    assert recorded == [("done.com", {"delta": True})]
