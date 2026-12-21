#!/usr/bin/env python3
"""Tests for Reconvault idle re-scan stalest-target selection."""

import os
import sqlite3
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(__file__))

import main  # noqa: E402
from main import max_completed_at_by_domain, pick_stalest_domain  # noqa: E402

NOW = datetime(2026, 12, 21, tzinfo=timezone.utc)


def test_picks_oldest_past_freshness():
    latest = {
        "a.com": "2026-12-20T10:00:00+00:00",
        "b.com": "2026-11-01T10:00:00+00:00",
        "c.com": "2026-12-19T10:00:00+00:00",
    }
    assert pick_stalest_domain(latest, set(), 7, NOW) == "b.com"


def test_skips_active_and_fresh():
    latest = {
        "a.com": "2026-12-20T10:00:00+00:00",
        "b.com": "2026-11-01T10:00:00+00:00",
        "c.com": "2026-12-01T10:00:00+00:00",
    }
    assert pick_stalest_domain(latest, {"b.com"}, 7, NOW) == "c.com"


def test_none_when_all_fresh():
    latest = {"a.com": "2026-12-20T10:00:00+00:00"}
    assert pick_stalest_domain(latest, set(), 7, NOW) is None


def test_malformed_timestamp_skipped():
    assert pick_stalest_domain({"a.com": "not-a-date"}, set(), 7, NOW) is None
    assert pick_stalest_domain({"a.com": ""}, set(), 7, NOW) is None
    assert pick_stalest_domain({"a.com": None}, set(), 7, NOW) is None


def test_age_boundary_is_inclusive():
    latest = {"a.com": "2026-12-14T00:00:00+00:00"}  # exactly 7 days old
    assert pick_stalest_domain(latest, set(), 7, NOW) == "a.com"


def test_naive_and_z_timestamps_parse():
    latest = {"a.com": "2026-11-01T00:00:00", "b.com": "2026-10-01T00:00:00Z"}
    assert pick_stalest_domain(latest, set(), 7, NOW) == "b.com"


def test_empty_returns_none():
    assert pick_stalest_domain({}, set(), 7, NOW) is None


def test_max_completed_at_by_domain(monkeypatch):
    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE TABLE completed_jobs (job_key TEXT PRIMARY KEY, domain TEXT NOT NULL,"
        " data TEXT NOT NULL, completed_at TEXT NOT NULL, created_at TEXT NOT NULL)"
    )
    rows = [
        ("k1", "a.com", "2026-12-01T00:00:00+00:00"),
        ("k2", "a.com", "2026-12-10T00:00:00+00:00"),
        ("k3", "b.com", "2026-11-05T00:00:00+00:00"),
    ]
    for key, dom, ts in rows:
        conn.execute("INSERT INTO completed_jobs VALUES (?,?,?,?,?)", (key, dom, "{}", ts, ts))
    monkeypatch.setattr(main, "get_db", lambda: conn)
    assert max_completed_at_by_domain() == {
        "a.com": "2026-12-10T00:00:00+00:00",
        "b.com": "2026-11-05T00:00:00+00:00",
    }


# ---------------- Task 3: forced re-scan ----------------

import pytest  # noqa: E402
from main import RescanRateLimiter, force_rescan  # noqa: E402


@pytest.fixture
def tmp_recon_db(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DATA_DIR", tmp_path)
    monkeypatch.setattr(main, "DB_FILE", tmp_path / "recon.db")
    monkeypatch.setattr(main, "DB_CONN", None)
    main.init_database()
    yield
    if main.DB_CONN is not None:
        main.DB_CONN.close()


def _seed_done_target(domain, options=None):
    state = {"targets": {}}
    tgt = main.ensure_target_state(state, domain)
    for key in list(tgt["flags"]):
        tgt["flags"][key] = True
    if options:
        tgt["options"].update(options)
    main.save_state(state)


def test_force_rescan_clears_all_done_flags(tmp_recon_db, monkeypatch):
    monkeypatch.setattr(main, "start_pipeline_job", lambda *a, **k: (True, "queued"))
    _seed_done_target("a.com")
    assert all(main.load_state("a.com")["targets"]["a.com"]["flags"].values())
    assert force_rescan("a.com") == (True, "queued")
    flags = main.load_state("a.com")["targets"]["a.com"]["flags"]
    assert flags and not any(flags.values())
    assert all(k.endswith("_done") for k in flags)


def test_force_rescan_enqueues(tmp_recon_db, monkeypatch):
    calls = []

    def fake(domain, wordlist, skip_nikto, interval):
        calls.append((domain, wordlist, skip_nikto, interval))
        return True, "ok"

    monkeypatch.setattr(main, "start_pipeline_job", fake)
    _seed_done_target("a.com", {"skip_nikto": True})
    force_rescan("a.com")
    assert calls == [("a.com", None, True, None)]


def test_force_rescan_unknown_domain_does_not_enqueue(tmp_recon_db, monkeypatch):
    calls = []
    monkeypatch.setattr(main, "start_pipeline_job", lambda *a, **k: calls.append(a) or (True, "x"))
    ok, _ = force_rescan("nope.com")
    assert ok is False and calls == []


def test_rate_limiter_blocks_beyond_cap():
    r = RescanRateLimiter(2)
    t0 = 1000.0
    assert r.allow(t0) and r.allow(t0) and not r.allow(t0)
    assert r.allow(t0 + 3601)
