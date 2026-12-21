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
