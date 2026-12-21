#!/usr/bin/env python3
"""
Tests for the staff-only vulnerability visibility helpers (nuclei + nikto).

Covers the predicate that decides who sees vulnerability scanner output and the
pure strip helpers that remove it from a copy of the data. The helpers must never
mutate their input.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

import main  # noqa: E402


def _subdomain():
    return {
        "httpx": {"status": 200},
        "screenshot": "shot.png",
        "takeover": [{"id": "t1"}],
        "cors": [{"id": "c1"}],
        "js": [{"id": "j1"}],
        "flags": ["interesting"],
        "nuclei_done": True,
        "nikto_done": True,
        "nuclei": [{"template-id": "cve-1", "severity": "high"}],
        "nikto": [{"id": "n1", "msg": "server leaks banner"}],
    }


def _target():
    return {
        "flags": {"active": True},
        "subdomains": {
            "a.example.com": _subdomain(),
            "b.example.com": {"httpx": {"status": 404}, "nuclei": []},
        },
    }


def _payload():
    return {
        "targets": {"example.com": _target()},
        "recent_rescans": [
            {"domain": "example.com", "nuclei_delta": {"new": 2}, "takeover_delta": {"new": 1}},
        ],
        "brain_suggestion": {"ok": True, "suggestion": "revisit a.example.com"},
        "_digests": {"example.com": "abc"},
    }


def test_predicate_admin_true_member_false_anon_false():
    assert main.viewer_can_see_vulns({"username": "root", "is_admin": True}) is True
    assert main.viewer_can_see_vulns({"username": "bob", "is_admin": False}) is False
    assert main.viewer_can_see_vulns({"username": "bob"}) is False
    assert main.viewer_can_see_vulns(None) is False


def test_strip_subdomain_removes_only_nuclei_nikto():
    original = _subdomain()
    stripped = main.strip_subdomain_vulns(original)

    assert "nuclei" not in stripped
    assert "nikto" not in stripped
    for key in ("httpx", "screenshot", "takeover", "cors", "js", "flags",
                "nuclei_done", "nikto_done"):
        assert stripped[key] == original[key]


def test_strip_subdomain_does_not_mutate_input():
    original = _subdomain()
    main.strip_subdomain_vulns(original)

    assert original["nuclei"] == [{"template-id": "cve-1", "severity": "high"}]
    assert original["nikto"] == [{"id": "n1", "msg": "server leaks banner"}]


def test_strip_target_does_not_mutate_input():
    original = _target()
    stripped = main.strip_target_vulns(original)

    assert "nuclei" not in stripped["subdomains"]["a.example.com"]
    assert "nikto" not in stripped["subdomains"]["a.example.com"]
    assert "nuclei" not in stripped["subdomains"]["b.example.com"]
    assert original["subdomains"]["a.example.com"]["nuclei"]
    assert original["subdomains"]["a.example.com"]["nikto"]
    assert original["subdomains"]["b.example.com"]["nuclei"] == []
    assert stripped["flags"] == {"active": True}


def test_strip_state_payload_strips_all_targets_and_rescan_delta():
    original = _payload()
    stripped = main.strip_state_payload_vulns(original)

    subs = stripped["targets"]["example.com"]["subdomains"]
    assert "nuclei" not in subs["a.example.com"]
    assert "nikto" not in subs["a.example.com"]
    assert "nuclei" not in subs["b.example.com"]

    rescan = stripped["recent_rescans"][0]
    assert "nuclei_delta" not in rescan
    assert rescan["takeover_delta"] == {"new": 1}
    assert rescan["domain"] == "example.com"

    assert stripped["brain_suggestion"] == original["brain_suggestion"]
    assert stripped["_digests"] == original["_digests"]


def test_strip_state_payload_does_not_mutate_input():
    original = _payload()
    main.strip_state_payload_vulns(original)

    assert original["targets"]["example.com"]["subdomains"]["a.example.com"]["nuclei"]
    assert original["recent_rescans"][0]["nuclei_delta"] == {"new": 2}


def test_strip_helpers_tolerate_unexpected_shapes():
    assert main.strip_subdomain_vulns({}) == {}
    assert main.strip_target_vulns({"subdomains": None}) == {"subdomains": None}
    assert main.strip_target_vulns({"subdomains": {"x": "not-a-dict"}}) == {"subdomains": {"x": "not-a-dict"}}
    assert main.strip_state_payload_vulns({"targets": None, "recent_rescans": "oops"}) == {
        "targets": None, "recent_rescans": "oops"}
    assert main.strip_state_payload_vulns({"recent_rescans": [None, "x"]}) == {
        "recent_rescans": [None, "x"]}
