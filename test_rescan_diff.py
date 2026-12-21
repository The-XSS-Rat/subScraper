#!/usr/bin/env python3
"""Tests for Reconvault re-scan snapshot / diff / change record."""

import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(__file__))

import main  # noqa: E402
from main import diff_snapshots, record_rescan_change, recent_rescan_changes, snapshot_target  # noqa: E402

NOW = datetime(2026, 12, 21, tzinfo=timezone.utc)
EMPTY = {"subdomains_added": [], "subdomains_removed": [], "status_changes": [],
         "new_takeovers": [], "nuclei_delta": 0}


def snap(subs=None, takeover=None, nuclei=0, cors=None):
    return {"subdomains": subs or {}, "takeover": takeover or [], "nuclei_count": nuclei, "cors": cors or []}


def test_diff_detects_added_and_removed_subdomains():
    before = snap({"a.x.com": {"status_code": 200, "title": "A"}, "b.x.com": {"status_code": 200, "title": "B"}})
    after = snap({"b.x.com": {"status_code": 200, "title": "B"}, "c.x.com": {"status_code": 200, "title": "C"}})
    d = diff_snapshots(before, after)
    assert d["subdomains_added"] == ["c.x.com"]
    assert d["subdomains_removed"] == ["a.x.com"]
    assert d["status_changes"] == []


def test_diff_detects_status_change():
    before = snap({"a.x.com": {"status_code": 200, "title": "A"}})
    after = snap({"a.x.com": {"status_code": 403, "title": "A"}})
    d = diff_snapshots(before, after)
    assert d["status_changes"] == [{"host": "a.x.com", "from": 200, "to": 403}]


def test_diff_new_takeovers_and_nuclei_delta():
    before = snap(takeover=[{"host": "old.x.com"}], nuclei=2)
    after = snap(takeover=[{"host": "old.x.com"}, {"host": "new.x.com"}], nuclei=5)
    d = diff_snapshots(before, after)
    assert d["new_takeovers"] == [{"host": "new.x.com"}]
    assert d["nuclei_delta"] == 3


def test_diff_empty_when_identical():
    s = snap({"a.x.com": {"status_code": 200, "title": "A"}}, [{"host": "h"}], 4)
    assert diff_snapshots(s, s) == EMPTY


def test_snapshot_target_reads_state(monkeypatch):
    state = {"targets": {"x.com": {
        "subdomains": {"a.x.com": {"httpx": {"status_code": 200, "title": "Hi"}, "nuclei": [{"id": 1}, {"id": 2}]},
                       "b.x.com": {}},
        "takeover": {"findings": [{"host": "a.x.com", "service": "s3"}], "summary": {"findings": 1}},
    }}}
    monkeypatch.setattr(main, "load_state", lambda domain=None: state)
    s = snapshot_target("x.com")
    assert s["subdomains"]["a.x.com"] == {"status_code": 200, "title": "Hi"}
    assert s["subdomains"]["b.x.com"] == {"status_code": None, "title": None}
    assert s["nuclei_count"] == 2
    assert s["takeover"] == [{"host": "a.x.com", "service": "s3"}]
    assert s["cors"] == []


def test_snapshot_unknown_target(monkeypatch):
    monkeypatch.setattr(main, "load_state", lambda domain=None: {"targets": {}})
    assert snapshot_target("nope.com") == snap()


def test_record_and_read_back(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "RESCAN_CHANGES_FILE", tmp_path / "rescan_changes.json")
    assert recent_rescan_changes() == []
    record_rescan_change("a.com", {"nuclei_delta": 1}, NOW)
    record_rescan_change("b.com", {"nuclei_delta": 2}, NOW)
    got = recent_rescan_changes()
    assert got[0]["domain"] == "b.com"  # newest first
    assert got[1]["domain"] == "a.com"
    assert got[0]["change"] == {"nuclei_delta": 2}
    assert got[0]["when"] == NOW.isoformat()


def test_store_capped_and_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "RESCAN_CHANGES_FILE", tmp_path / "rescan_changes.json")
    for i in range(main.MAX_RESCAN_CHANGES + 5):
        record_rescan_change(f"d{i}.com", {}, NOW)
    all_ = recent_rescan_changes(limit=10_000)
    assert len(all_) == main.MAX_RESCAN_CHANGES
    assert all_[0]["domain"] == f"d{main.MAX_RESCAN_CHANGES + 4}.com"
    assert len(recent_rescan_changes(limit=3)) == 3


def test_corrupt_store_is_tolerated(tmp_path, monkeypatch):
    f = tmp_path / "rescan_changes.json"
    f.write_text("{not json")
    monkeypatch.setattr(main, "RESCAN_CHANGES_FILE", f)
    assert recent_rescan_changes() == []
    record_rescan_change("a.com", {}, NOW)
    assert len(recent_rescan_changes()) == 1
