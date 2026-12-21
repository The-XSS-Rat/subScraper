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


# ---------------- Task 8: brain cadence branch ----------------


def _brain_setup(monkeypatch):
    """Idle box, clean pending/job state, and a reset brain cadence so the
    brain branch is free to fire on the first tick."""
    monkeypatch.setattr(main, "MAX_RUNNING_JOBS", 2)
    monkeypatch.setattr(main, "PENDING_RESCANS", {})
    monkeypatch.setattr(main, "RUNNING_JOBS", {})
    monkeypatch.setattr(main, "JOB_QUEUE", deque())
    monkeypatch.setattr(main, "recon_is_idle", lambda: True)
    monkeypatch.setattr(main, "max_completed_at_by_domain",
                        lambda: {"a.com": OLD_TS, "b.com": OLD_TS})
    monkeypatch.setattr(main, "LATEST_BRAIN_SUGGESTION", None)
    monkeypatch.setattr(main, "LAST_BRAIN_CALL_TS", None)


def test_tick_calls_brain_when_interval_elapsed(monkeypatch):
    _brain_setup(monkeypatch)
    seen = {}
    monkeypatch.setattr(
        main, "brain_suggest_call",
        lambda summary: seen.update(summary=summary) or {"ok": True, "suggestion": "scan a.com"})
    # idle_rescan absent: only the brain branch may act.
    cfg = {"brain_suggest_enabled": True, "brain_suggest_min_interval": 3600}
    main.idle_watcher_tick(_ctx(cfg))
    stored = main.latest_brain_suggestion()
    assert stored is not None
    assert stored["suggestion"] == "scan a.com"
    assert "a.com" in stored["targets"]
    # Brain input carried only host/age/flags — no member PII.
    assert set(seen["summary"]["targets"][0]) == {"host", "age_days", "flags"}


def test_tick_skips_brain_within_interval(monkeypatch):
    _brain_setup(monkeypatch)
    calls = []
    monkeypatch.setattr(
        main, "brain_suggest_call",
        lambda summary: calls.append(summary) or {"ok": True, "suggestion": "x"})
    cfg = {"brain_suggest_enabled": True, "brain_suggest_min_interval": 3600}
    ctx = _ctx(cfg)
    main.idle_watcher_tick(ctx)   # fires
    main.idle_watcher_tick(ctx)   # within interval -> skipped
    main.idle_watcher_tick(ctx)   # still within -> skipped
    assert len(calls) == 1


def test_tick_skips_brain_when_disabled(monkeypatch):
    _brain_setup(monkeypatch)
    calls = []
    monkeypatch.setattr(
        main, "brain_suggest_call",
        lambda summary: calls.append(summary) or {"ok": True, "suggestion": "x"})
    cfg = {"brain_suggest_enabled": False, "brain_suggest_min_interval": 0}
    assert main.idle_watcher_tick(_ctx(cfg)) is None
    assert calls == []
    assert main.latest_brain_suggestion() is None


def test_tick_brain_records_time_even_on_failure(monkeypatch):
    """A failed brain call still consumes the interval — no retry storm."""
    _brain_setup(monkeypatch)
    calls = []
    monkeypatch.setattr(main, "brain_suggest_call",
                        lambda summary: calls.append(summary) or None)
    cfg = {"brain_suggest_enabled": True, "brain_suggest_min_interval": 3600}
    ctx = _ctx(cfg)
    main.idle_watcher_tick(ctx)   # attempt (fails, stores nothing)
    main.idle_watcher_tick(ctx)   # within interval -> no retry
    assert len(calls) == 1
    assert main.latest_brain_suggestion() is None


def test_tick_skips_brain_when_busy(monkeypatch):
    _brain_setup(monkeypatch)
    monkeypatch.setattr(main, "recon_is_idle", lambda: False)  # busy
    calls = []
    monkeypatch.setattr(
        main, "brain_suggest_call",
        lambda summary: calls.append(summary) or {"ok": True, "suggestion": "x"})
    cfg = {"brain_suggest_enabled": True, "brain_suggest_min_interval": 0}
    assert main.idle_watcher_tick(_ctx(cfg)) is None
    assert calls == []


def test_brain_branch_does_not_enqueue_rescan(monkeypatch):
    """Independence: brain on, re-scan off -> brain fires, no force_rescan."""
    _brain_setup(monkeypatch)
    rescans = _record_force_rescan(monkeypatch)
    monkeypatch.setattr(main, "brain_suggest_call",
                        lambda summary: {"ok": True, "suggestion": "x"})
    cfg = {"brain_suggest_enabled": True, "brain_suggest_min_interval": 0,
           "idle_rescan_enabled": False}
    main.idle_watcher_tick(_ctx(cfg))
    assert rescans == []
    assert main.latest_brain_suggestion() is not None


def test_rescan_branch_does_not_call_brain(monkeypatch):
    """Independence: re-scan on, brain off -> re-scan fires, no brain call."""
    _base_setup(monkeypatch, max_jobs=2)
    monkeypatch.setattr(main, "LATEST_BRAIN_SUGGESTION", None)
    monkeypatch.setattr(main, "LAST_BRAIN_CALL_TS", None)
    calls = _record_force_rescan(monkeypatch)
    brain_calls = []
    monkeypatch.setattr(main, "brain_suggest_call", lambda s: brain_calls.append(s) or None)
    cfg = {"idle_rescan_enabled": True, "idle_confirm_polls": 1,
           "brain_suggest_enabled": False}
    assert main.idle_watcher_tick(_ctx(cfg)) == "stale.com"
    assert calls == ["stale.com"]
    assert brain_calls == []


def test_tick_brain_refires_after_interval(monkeypatch):
    """Past brain_suggest_min_interval the brain fires again (guards a
    never-re-fires regression)."""
    _brain_setup(monkeypatch)
    calls = []
    monkeypatch.setattr(
        main, "brain_suggest_call",
        lambda summary: calls.append(summary) or {"ok": True, "suggestion": "x"})
    clock = [1000.0]
    monkeypatch.setattr(main.time, "time", lambda: clock[0])
    cfg = {"brain_suggest_enabled": True, "brain_suggest_min_interval": 3600}
    ctx = _ctx(cfg)
    main.idle_watcher_tick(ctx)          # fires at t=1000
    clock[0] = 1000.0 + 1800             # within interval
    main.idle_watcher_tick(ctx)          # skipped
    clock[0] = 1000.0 + 3600 + 1         # past interval
    main.idle_watcher_tick(ctx)          # fires again
    assert len(calls) == 2


def test_tick_brain_branch_never_breaks_rescan(monkeypatch):
    """Guard: a raising summary build must not propagate and skip the re-scan
    decision — the re-scan branch still runs this same tick."""
    _base_setup(monkeypatch, max_jobs=2)
    monkeypatch.setattr(main, "LATEST_BRAIN_SUGGESTION", None)
    monkeypatch.setattr(main, "LAST_BRAIN_CALL_TS", None)
    calls = _record_force_rescan(monkeypatch)
    monkeypatch.setattr(main, "max_completed_at_by_domain", lambda: {"stale.com": OLD_TS})
    monkeypatch.setattr(main, "build_brain_summary",
                        lambda t, n: (_ for _ in ()).throw(RuntimeError("boom")))
    cfg = {"idle_rescan_enabled": True, "idle_confirm_polls": 1,
           "brain_suggest_enabled": True, "brain_suggest_min_interval": 0}
    # Must not raise, and the re-scan branch must still fire.
    assert main.idle_watcher_tick(_ctx(cfg)) == "stale.com"
    assert calls == ["stale.com"]


# ---------------- Task 8: watcher thread runs when EITHER branch is on ----------------


def test_worker_loop_does_not_park_when_only_brain_enabled(monkeypatch):
    """The loop must reach idle_watcher_tick when only the brain flag is on."""
    monkeypatch.setattr(main, "IDLE_WATCHER_THREAD", threading.current_thread())
    monkeypatch.setattr(main, "IDLE_RESCAN_ENABLED", False)
    monkeypatch.setattr(main, "BRAIN_SUGGEST_ENABLED", True)
    monkeypatch.setattr(main, "get_config",
                        lambda: {"idle_watcher_poll_interval": 1, "idle_rescan_max_per_hour": 2})
    ticks = []
    monkeypatch.setattr(main, "idle_watcher_tick", lambda ctx: ticks.append(ctx))

    class _Stop(Exception):
        pass

    def fake_sleep(_seconds):
        raise _Stop()

    monkeypatch.setattr(main.time, "sleep", fake_sleep)
    with pytest.raises(_Stop):
        main.idle_watcher_worker_loop()
    assert len(ticks) == 1  # reached the tick instead of parking


def test_worker_loop_parks_when_both_off(monkeypatch):
    monkeypatch.setattr(main, "IDLE_WATCHER_THREAD", threading.current_thread())
    monkeypatch.setattr(main, "IDLE_RESCAN_ENABLED", False)
    monkeypatch.setattr(main, "BRAIN_SUGGEST_ENABLED", False)
    monkeypatch.setattr(main, "get_config", lambda: {"idle_watcher_poll_interval": 1})
    ticks = []
    monkeypatch.setattr(main, "idle_watcher_tick", lambda ctx: ticks.append(ctx))

    class _Stop(Exception):
        pass

    def fake_sleep(_seconds):
        raise _Stop()

    monkeypatch.setattr(main.time, "sleep", fake_sleep)
    with pytest.raises(_Stop):
        main.idle_watcher_worker_loop()
    assert ticks == []  # parked before the tick


def test_apply_limits_starts_watcher_when_only_brain_enabled(monkeypatch):
    """Startup must launch the watcher thread when only the brain flag is on."""
    # Preserve globals apply_concurrency_limits mutates so they restore.
    for g in ["IDLE_RESCAN_ENABLED", "BRAIN_SUGGEST_ENABLED", "MAX_RUNNING_JOBS",
              "GLOBAL_RATE_LIMIT_DELAY", "DYNAMIC_MODE_ENABLED", "AUTO_BACKUP_ENABLED",
              "AUTO_CLEANUP_ENABLED"]:
        monkeypatch.setattr(main, g, getattr(main, g))
    started, stopped = [], []
    monkeypatch.setattr(main, "start_idle_watcher_worker", lambda: started.append(True))
    monkeypatch.setattr(main, "stop_idle_watcher_worker", lambda: stopped.append(True))
    for name in ["start_dynamic_mode_worker", "stop_dynamic_mode_worker",
                 "start_auto_backup_worker", "stop_auto_backup_worker",
                 "start_cleanup_worker", "stop_cleanup_worker", "schedule_jobs"]:
        monkeypatch.setattr(main, name, lambda *a, **k: None)

    main.apply_concurrency_limits({"brain_suggest_enabled": True, "idle_rescan_enabled": False})
    assert started == [True] and stopped == []
    assert main.BRAIN_SUGGEST_ENABLED is True
    assert main.IDLE_RESCAN_ENABLED is False


# -------- Final review: orphaned-loop self-exit + force_rescan failure --------


def test_worker_loop_self_exits_when_orphaned(monkeypatch):
    """A loop that is no longer the registered thread terminates at once,
    without ticking or sleeping — so a stop/start toggle never leaves two
    loops racing the rate limiter / brain cadence / PENDING_RESCANS."""
    sentinel = threading.Thread(target=lambda: None)  # not the current thread
    monkeypatch.setattr(main, "IDLE_WATCHER_THREAD", sentinel)
    monkeypatch.setattr(main, "IDLE_RESCAN_ENABLED", True)
    monkeypatch.setattr(main, "BRAIN_SUGGEST_ENABLED", True)
    ticks, slept = [], []
    monkeypatch.setattr(main, "idle_watcher_tick", lambda ctx: ticks.append(ctx))
    monkeypatch.setattr(main, "get_config", lambda: {})
    monkeypatch.setattr(main.time, "sleep", lambda s: slept.append(s))
    # Returns on its own (no infinite loop) because it is orphaned.
    main.idle_watcher_worker_loop()
    assert ticks == []
    assert slept == []


def test_stop_then_start_orphans_the_old_loop(monkeypatch):
    """After stop() clears the global, the old loop self-exits instead of
    unparking alongside a freshly started thread."""
    monkeypatch.setattr(main, "IDLE_WATCHER_THREAD", None)  # as stop() leaves it
    monkeypatch.setattr(main, "IDLE_RESCAN_ENABLED", True)
    ticks = []
    monkeypatch.setattr(main, "idle_watcher_tick", lambda ctx: ticks.append(ctx))
    monkeypatch.setattr(main, "get_config", lambda: {})
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    main.idle_watcher_worker_loop()  # returns immediately; old loop is orphaned
    assert ticks == []


def test_tick_rescan_not_recorded_when_force_rescan_fails(monkeypatch):
    """A failed enqueue leaves no PENDING entry and refunds the hourly slot."""
    _base_setup(monkeypatch, max_jobs=2)
    monkeypatch.setattr(main, "snapshot_target", lambda d: {"snap": d})
    fr_calls = []
    monkeypatch.setattr(main, "force_rescan",
                        lambda d: fr_calls.append(d) or (False, "queue full"))
    rl = main.RescanRateLimiter(2)
    cfg = {"idle_rescan_enabled": True, "idle_confirm_polls": 1}
    assert main.idle_watcher_tick(_ctx(cfg, rate_limiter=rl)) is None
    assert fr_calls == ["stale.com"]
    assert main.PENDING_RESCANS == {}   # nothing recorded
    assert rl._stamps == []             # slot refunded, hourly budget not burned
