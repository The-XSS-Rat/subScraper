#!/usr/bin/env python3
"""
The dashboard is one large inline <script>. A load-time runtime error there
blanks the entire UI while every Python test still passes, so this executes the
script against a DOM stub and fails if it throws.
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, os.path.dirname(__file__))

with patch('main.ensure_dirs'), \
     patch('main.init_database'), \
     patch('main.migrate_json_to_sqlite'):
    import main  # noqa: E402

SMOKE_SCRIPT = Path(__file__).parent / "tools" / "dashboard_smoke.js"


def extract_dashboard_script() -> str:
    blocks = re.findall(r"<script>(.*?)</script>", main.INDEX_HTML, re.DOTALL)
    assert blocks, "no inline script found in INDEX_HTML"
    return "\n".join(blocks)


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_dashboard_script_loads_without_runtime_errors():
    """
    Catches the class of bug that only shows up in a browser: using a const
    before its declaration, calling an undefined function at load time, and
    similar. `node --check` parses but never executes, so it misses these.
    """
    assert SMOKE_SCRIPT.exists(), f"missing smoke harness at {SMOKE_SCRIPT}"
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as handle:
        handle.write(extract_dashboard_script())
        script_path = handle.name
    try:
        result = subprocess.run(["node", str(SMOKE_SCRIPT), script_path],
                                capture_output=True, text=True, timeout=120)
    finally:
        os.unlink(script_path)
    assert result.returncode == 0, (
        "dashboard script failed to load:\n"
        + (result.stderr or result.stdout).strip()
    )


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_dashboard_script_parses():
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as handle:
        handle.write(extract_dashboard_script())
        script_path = handle.name
    try:
        result = subprocess.run(["node", "--check", script_path],
                                capture_output=True, text=True, timeout=120)
    finally:
        os.unlink(script_path)
    assert result.returncode == 0, result.stderr


def test_every_referenced_view_has_a_section():
    """Each nav link must point at a section that exists."""
    views = set(re.findall(r'class="nav-link" data-view="([a-z-]+)"', main.INDEX_HTML))
    sections = set(re.findall(r'<section class="module" data-view="([a-z-]+)"', main.INDEX_HTML))
    assert views, "no nav links found"
    assert views <= sections, f"nav links without a section: {sorted(views - sections)}"


def test_state_payload_exposes_brain_and_rescans(tmp_path, monkeypatch):
    """Task 8: the dashboard state payload carries brain_suggestion and
    recent_rescans (empty/None allowed)."""
    monkeypatch.setattr(main, "DATA_DIR", tmp_path)
    monkeypatch.setattr(main, "DB_FILE", tmp_path / "recon.db")
    monkeypatch.setattr(main, "DB_CONN", None)
    main.init_database()
    try:
        monkeypatch.setattr(main, "load_completed_jobs", lambda: {})
        monkeypatch.setattr(main, "latest_brain_suggestion",
                            lambda: {"suggestion": "look at a.com",
                                     "stored_at": "2026-12-21T00:00:00+00:00",
                                     "targets": ["a.com"]})
        monkeypatch.setattr(main, "recent_rescan_changes",
                            lambda limit=20: [{"domain": "a.com", "change": {},
                                               "when": "2026-12-21T00:00:00+00:00"}])
        payload = main.build_state_payload_summary()
    finally:
        if main.DB_CONN is not None:
            main.DB_CONN.close()
            main.DB_CONN = None

    assert "brain_suggestion" in payload
    assert "recent_rescans" in payload
    assert payload["brain_suggestion"]["suggestion"] == "look at a.com"
    assert payload["recent_rescans"][0]["domain"] == "a.com"


def test_state_payload_brain_and_rescans_default_empty(tmp_path, monkeypatch):
    """Nothing stored yet -> brain_suggestion None, recent_rescans []."""
    monkeypatch.setattr(main, "DATA_DIR", tmp_path)
    monkeypatch.setattr(main, "DB_FILE", tmp_path / "recon.db")
    monkeypatch.setattr(main, "DB_CONN", None)
    monkeypatch.setattr(main, "RESCAN_CHANGES_FILE", tmp_path / "rescan_changes.json")
    monkeypatch.setattr(main, "LATEST_BRAIN_SUGGESTION", None)
    main.init_database()
    try:
        monkeypatch.setattr(main, "load_completed_jobs", lambda: {})
        payload = main.build_state_payload_summary()
    finally:
        if main.DB_CONN is not None:
            main.DB_CONN.close()
            main.DB_CONN = None

    assert payload["brain_suggestion"] is None
    assert payload["recent_rescans"] == []
