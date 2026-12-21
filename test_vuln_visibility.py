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


# ---------------------------------------------------------------------------
# HTTP handler tests: /api/state, /api/domain, /api/subdomain
# ---------------------------------------------------------------------------

import json  # noqa: E402
import shutil  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import urllib.error  # noqa: E402
import urllib.request  # noqa: E402
from http.server import ThreadingHTTPServer  # noqa: E402
from pathlib import Path  # noqa: E402

import pytest  # noqa: E402

_DOMAIN = "vulnvis.example.com"
_SUB = "admin.vulnvis.example.com"


@pytest.fixture(scope="module")
def http():
    """Real server on an isolated data dir with one admin and one member session."""
    tmpdir = Path(tempfile.mkdtemp(prefix="vuln-vis-test-"))
    names = ("DATA_DIR", "DB_FILE", "STATE_FILE", "LOCK_FILE", "CONFIG_FILE",
             "HISTORY_DIR", "SCREENSHOTS_DIR", "BACKUPS_DIR")
    saved = {name: getattr(main, name) for name in names}
    saved_conn = main.DB_CONN

    main.DATA_DIR = tmpdir
    main.DB_FILE = tmpdir / "recon.db"
    main.STATE_FILE = tmpdir / "state.json"
    main.LOCK_FILE = tmpdir / ".lock"
    main.CONFIG_FILE = tmpdir / "config.json"
    main.HISTORY_DIR = tmpdir / "history"
    main.SCREENSHOTS_DIR = tmpdir / "screenshots"
    main.BACKUPS_DIR = tmpdir / "backups"
    main.DB_CONN = None

    main.ensure_dirs()
    main.ensure_database()
    main.create_user("vv-admin", "vv-pass-admin", True)
    main.create_user("vv-member", "vv-pass-member", False)

    state = main.load_state()
    main.add_subdomains_to_state(state, _DOMAIN, [_SUB], "test")
    sub = main.ensure_target_state(state, _DOMAIN)["subdomains"][_SUB]
    sub["httpx"] = {"url": "https://" + _SUB, "status_code": 200}
    sub["nuclei"] = [{"template_id": "jenkins-panel", "severity": "high"}]
    sub["nikto"] = [{"msg": "Directory indexing found"}]
    main.save_state(state)
    for src, text in (("nuclei", "[high] jenkins-panel"), ("nikto", "+ OSVDB-3092"),
                      ("NUCLEI stderr", "nuclei warn"), ("nikto stderr", "nikto warn"),
                      ("httpx", "200 admin"), ("amass", "found admin")):
        main.append_domain_history(_DOMAIN, {"source": src, "text": text})
    main.flush_domain_history()
    with main.JOB_LOCK:
        main.RUNNING_JOBS[_DOMAIN] = {
            "status": "running", "progress": 10, "steps": {},
            "logs": [{"ts": "t", "source": s_, "text": s_ + " line"}
                     for s_ in ("nuclei", "nikto", "nikto stderr", "httpx", "amass")],
        }
    try:
        main.invalidate_state_cache()
    except Exception:
        pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), main.CommandCenterHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    admin = main.create_session(main.authenticate_user("vv-admin", "vv-pass-admin"))
    member = main.create_session(main.authenticate_user("vv-member", "vv-pass-member"))

    def call(path, cookie, headers=None):
        req = urllib.request.Request(base + path, method="GET")
        req.add_header("Cookie", f"session_token={cookie}")
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            with urllib.request.urlopen(req) as resp:
                status, raw, hdrs = resp.status, resp.read(), resp.headers
        except urllib.error.HTTPError as exc:
            status, raw, hdrs = exc.code, exc.read(), exc.headers
        try:
            body = json.loads(raw)
        except json.JSONDecodeError:
            body = {}
        return status, body, hdrs

    def raw(path, cookie):
        req = urllib.request.Request(base + path, method="GET")
        req.add_header("Cookie", f"session_token={cookie}")
        with urllib.request.urlopen(req) as resp:
            return resp.status, resp.read().decode("utf-8")

    yield type("Client", (), {"call": staticmethod(call), "raw": staticmethod(raw),
                              "admin": admin, "member": member, "base": base})

    server.shutdown()
    with main.JOB_LOCK:
        main.RUNNING_JOBS.pop(_DOMAIN, None)
    try:
        main.DB_CONN.close()
    except Exception:
        pass
    for name, value in saved.items():
        setattr(main, name, value)
    main.DB_CONN = saved_conn
    shutil.rmtree(tmpdir, ignore_errors=True)


def _state_sub(body):
    return body["targets"][_DOMAIN]["subdomains"][_SUB]


def test_state_api_strips_vulns_for_member(http):
    status, body, _ = http.call("/api/state?full=true", http.member)
    assert status == 200
    sub = _state_sub(body)
    assert "nuclei" not in sub
    assert "nikto" not in sub
    assert sub["httpx"]["status_code"] == 200


def test_state_api_keeps_vulns_for_admin(http):
    status, body, _ = http.call("/api/state?full=true", http.admin)
    assert status == 200
    sub = _state_sub(body)
    assert sub["nuclei"]
    assert sub["nikto"]


def test_state_api_paginated_strips_vulns_for_member(http):
    status, body, _ = http.call("/api/state?full=true&page=1&per_page=50", http.member)
    assert status == 200
    sub = _state_sub(body)
    assert "nuclei" not in sub
    assert "nikto" not in sub
    _, admin_body, _ = http.call("/api/state?full=true&page=1&per_page=50", http.admin)
    assert _state_sub(admin_body)["nuclei"]


def test_state_api_admin_unaffected_after_member_request(http):
    http.call("/api/state?full=true", http.member)
    _, body, _ = http.call("/api/state?full=true", http.admin)
    sub = _state_sub(body)
    assert sub["nuclei"]
    assert sub["nikto"]


def test_state_api_member_etag_differs_from_admin(http):
    _, _, admin_hdrs = http.call("/api/state?full=true", http.admin)
    _, _, member_hdrs = http.call("/api/state?full=true", http.member)
    admin_etag = admin_hdrs["ETag"]
    member_etag = member_hdrs["ETag"]
    assert admin_etag and member_etag and admin_etag != member_etag

    # A member presenting the admin ETag must get the stripped payload, not a 304.
    status, body, _ = http.call("/api/state?full=true", http.member, {"If-None-Match": admin_etag})
    assert status == 200
    assert "nuclei" not in _state_sub(body)

    # A member presenting their own ETag still gets a 304.
    status, _, _ = http.call("/api/state?full=true", http.member, {"If-None-Match": member_etag})
    assert status == 304

    # An admin presenting the member ETag must not 304 either.
    status, body, _ = http.call("/api/state?full=true", http.admin, {"If-None-Match": member_etag})
    assert status == 200
    assert _state_sub(body)["nuclei"]


def test_domain_api_member_stripped_admin_full(http):
    _, member, _ = http.call(f"/api/domain/{_DOMAIN}", http.member)
    sub = member["data"]["subdomains"][_SUB]
    assert "nuclei" not in sub and "nikto" not in sub
    assert sub["httpx"]["status_code"] == 200

    _, admin, _ = http.call(f"/api/domain/{_DOMAIN}", http.admin)
    sub = admin["data"]["subdomains"][_SUB]
    assert sub["nuclei"] and sub["nikto"]


def test_subdomain_api_member_stripped_admin_full(http):
    _, member, _ = http.call(f"/api/subdomain/{_DOMAIN}/{_SUB}", http.member)
    assert "nuclei" not in member["data"] and "nikto" not in member["data"]
    assert member["data"]["httpx"]["status_code"] == 200

    _, admin, _ = http.call(f"/api/subdomain/{_DOMAIN}/{_SUB}", http.admin)
    assert admin["data"]["nuclei"] and admin["data"]["nikto"]


def test_strip_history_vulns_drops_only_scanner_sources():
    events = [
        {"source": "nuclei", "text": "a"}, {"source": "NUCLEI stderr", "text": "b"},
        {"source": "nikto", "text": "c"}, {"source": "nikto stderr", "text": "d"},
        {"source": "httpx", "text": "e"}, {"source": "amass", "text": "f"},
        {"text": "no source"}, "junk", None,
    ]
    kept = main.strip_history_vulns(events)
    assert [e["text"] for e in kept if isinstance(e, dict)] == ["e", "f", "no source"]
    assert len(events) == 9
    assert main.strip_history_vulns(None) is None


def _sources(events):
    return {e["source"] for e in events}


_VULN_SOURCES = {"nuclei", "nikto", "NUCLEI stderr", "nikto stderr"}


def test_subdomain_api_history_stripped_for_member_full_for_admin(http):
    _, member, _ = http.call(f"/api/subdomain/{_DOMAIN}/{_SUB}", http.member)
    src = _sources(member["history"])
    assert {"httpx", "amass"} <= src
    assert not (src & _VULN_SOURCES)

    _, admin, _ = http.call(f"/api/subdomain/{_DOMAIN}/{_SUB}", http.admin)
    assert _VULN_SOURCES <= _sources(admin["history"])


def test_history_route_stripped_for_member_full_for_admin(http):
    _, member, _ = http.call(f"/api/history?domain={_DOMAIN}", http.member)
    src = _sources(member["events"])
    assert {"httpx", "amass"} <= src
    assert not (src & _VULN_SOURCES)

    _, admin, _ = http.call(f"/api/history?domain={_DOMAIN}", http.admin)
    assert _VULN_SOURCES <= _sources(admin["events"])


def test_history_commands_route_stripped_for_member(http):
    main.append_domain_history(_DOMAIN, {"source": "nuclei", "text": "$ nuclei -u x"})
    main.append_domain_history(_DOMAIN, {"source": "httpx", "text": "$ httpx -u x"})
    _, member, _ = http.call(f"/api/history/commands?domain={_DOMAIN}", http.member)
    assert _sources(member["commands"]) == {"httpx"}
    _, admin, _ = http.call(f"/api/history/commands?domain={_DOMAIN}", http.admin)
    assert {"nuclei", "httpx"} <= _sources(admin["commands"])


def test_state_api_job_logs_stripped_for_member_full_for_admin(http):
    def logs(body):
        jobs = [j for j in body["running_jobs"] if j["domain"] == _DOMAIN]
        assert jobs
        return {e["source"] for e in jobs[0]["logs"]}

    _, member, _ = http.call("/api/state?full=true", http.member)
    assert logs(member) == {"httpx", "amass"}
    _, admin, _ = http.call("/api/state?full=true", http.admin)
    assert logs(admin) == {"nuclei", "nikto", "nikto stderr", "httpx", "amass"}


def test_strip_state_payload_strips_job_logs_without_mutating():
    payload = {"running_jobs": [{"logs": [{"source": "nuclei", "text": "x"},
                                          {"source": "httpx", "text": "y"}]},
                                {"logs": None}, "junk"]}
    out = main.strip_state_payload_vulns(payload)
    assert out["running_jobs"][0]["logs"] == [{"source": "httpx", "text": "y"}]
    assert len(payload["running_jobs"][0]["logs"]) == 2


def test_export_state_member_has_no_findings(http):
    _, text = http.raw("/api/export/state", http.member)
    sub = _state_sub(json.loads(text))
    assert "nuclei" not in sub and "nikto" not in sub
    assert sub["httpx"]["status_code"] == 200
    _, admin_text = http.raw("/api/export/state", http.admin)
    admin_sub = _state_sub(json.loads(admin_text))
    assert admin_sub["nuclei"] and admin_sub["nikto"]


def _csv_header(text):
    return text.splitlines()[0].split(",")


def test_export_csv_member_omits_finding_columns(http):
    _, member_text = http.raw("/api/export/csv", http.member)
    header = _csv_header(member_text)
    assert "nuclei_findings" not in header and "nikto_findings" not in header
    assert header == ["domain", "subdomains", "http_entries", "screenshots"]
    assert member_text.splitlines()[1].split(",")[0] == _DOMAIN
    _, admin_text = http.raw("/api/export/csv", http.admin)
    admin_header = _csv_header(admin_text)
    assert "nuclei_findings" in admin_header and "nikto_findings" in admin_header


def test_export_subdomains_csv_member_omits_finding_columns(http):
    _, member_text = http.raw("/api/export/subdomains/csv", http.member)
    header = _csv_header(member_text)
    assert "nuclei_findings" not in header and "nikto_findings" not in header
    assert header == ["subdomain", "parent_domain", "status_code", "title",
                      "server", "has_screenshot", "sources"]
    assert member_text.splitlines()[1].split(",")[0] == _SUB
    _, admin_text = http.raw("/api/export/subdomains/csv", http.admin)
    admin_header = _csv_header(admin_text)
    assert "nuclei_findings" in admin_header and "nikto_findings" in admin_header


def test_export_subdomains_txt_identical_for_member_and_admin(http):
    _, member_text = http.raw("/api/export/subdomains/txt", http.member)
    _, admin_text = http.raw("/api/export/subdomains/txt", http.admin)
    assert member_text == admin_text
    assert _SUB in member_text


def test_csv_builders_default_include_vulns_and_do_not_mutate():
    import copy
    state = {"targets": {_DOMAIN: {"subdomains": {_SUB: {
        "httpx": {"status_code": 200}, "nuclei": [{"severity": "high"}],
        "nikto": [{"msg": "x"}], "sources": ["test"]}}}}}
    before = copy.deepcopy(state)
    assert b"nuclei_findings" in main.build_targets_csv(state)
    assert b"nuclei_findings" in main.export_subdomains_csv(state, {})
    assert b"nuclei_findings" not in main.build_targets_csv(state, include_vulns=False)
    assert b"nikto_findings" not in main.export_subdomains_csv(state, {}, include_vulns=False)
    assert state == before


# --- Raw doors: DB viewer + raw nuclei/nikto result files -------------------

def _raw_result_files():
    for name in ("nuclei_x.json", "nikto_x.json", "httpx_x.json"):
        (main.DATA_DIR / name).write_text('{"ok": true}')


def test_db_tables_forbidden_for_member(http):
    status, _, _ = http.call("/api/db/tables", http.member)
    assert status == 403


def test_db_tables_ok_for_admin(http):
    status, body, _ = http.call("/api/db/tables", http.admin)
    assert status == 200 and body.get("success") is True


def test_db_table_rows_forbidden_for_member(http):
    status, _, _ = http.call("/api/db/table/users", http.member)
    assert status == 403


def test_results_nuclei_forbidden_for_member(http):
    _raw_result_files()
    status, _, _ = http.call("/results/nuclei_x.json", http.member)
    assert status == 403


def test_results_nuclei_ok_for_admin(http):
    _raw_result_files()
    status, _, _ = http.call("/results/nuclei_x.json", http.admin)
    assert status == 200


def test_results_nikto_forbidden_for_member(http):
    _raw_result_files()
    status, _, _ = http.call("/results/nikto_x.json", http.member)
    assert status == 403


def test_results_httpx_ok_for_member(http):
    _raw_result_files()
    status, _, _ = http.call("/results/httpx_x.json", http.member)
    assert status == 200


def _bypass_status(http, path):
    (main.DATA_DIR / "nuclei_x.json").write_text('{"secret": "NUCLEI-SECRET"}')
    (main.DATA_DIR / "nikto_x.json").write_text('{"secret": "NIKTO-SECRET"}')
    req = urllib.request.Request(http.base + path, method="GET")
    req.add_header("Cookie", f"session_token={http.member}")
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


@pytest.mark.parametrize("path", [
    "/results/httpx_/../nuclei_x.json",
    "/results/httpx_/%2e%2e/nuclei_x.json",
    "/results/httpx_%2f%2e%2e%2fnuclei_x.json",
    "/results/ffuf_/../nikto_x.json",
    "/results/httpx_/../NUCLEI_x.json",
    "/results/httpx_/../NIKTO_x.json",
    "/results/ffuf_/../NUCLEI_x.json",
    "/results/ffuf_/../Nikto_x.json",
])
def test_results_prefix_traversal_bypass_blocked_for_member(http, path):
    status, body = _bypass_status(http, path)
    assert status in (403, 404)
    assert "SECRET" not in body


# ---------------------------------------------------------------------------
# Agent API: member sessions must not see nuclei/nikto (api keys and admins do)
# ---------------------------------------------------------------------------

_AGENT_DOMAIN = "agentvis.example.com"
_AGENT_PROGRAM = "agentvis"


@pytest.fixture(scope="module")
def agent_program(http):
    status, _, _ = _agent_post(http, "/api/agent/programs", {
        "id": _AGENT_PROGRAM, "name": "AgentVis", "platform": "hackerone",
        "in_scope": ["*." + _AGENT_DOMAIN],
    })
    assert status in (200, 201)
    state = main.load_state()
    main.add_subdomains_to_state(state, _AGENT_DOMAIN, ["www." + _AGENT_DOMAIN], "test")
    target = main.ensure_target_state(state, _AGENT_DOMAIN)
    sub = target["subdomains"]["www." + _AGENT_DOMAIN]
    sub["httpx"] = {"url": "https://www." + _AGENT_DOMAIN, "status_code": 200, "title": "Home"}
    sub["nuclei"] = [{"template_id": "t1", "severity": "high"}, {"template_id": "t2", "severity": "low"}]
    sub["nikto"] = [{"msg": "indexing", "severity": "medium"}]
    target["endpoints"] = ["https://www." + _AGENT_DOMAIN + "/a"]
    target["js_scan"] = {"secrets": [{"type": "aws_key", "match": "AKIA***"}],
                         "params": [], "endpoints": [], "files": [], "summary": {}}
    main.save_state(state)
    try:
        main.invalidate_state_cache()
    except Exception:
        pass
    return _AGENT_PROGRAM


def _agent_post(http, path, body):
    req = urllib.request.Request(http.base + path, data=json.dumps(body).encode(), method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("Cookie", f"session_token={http.admin}")
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, json.loads(resp.read() or b"{}"), resp.headers
    except urllib.error.HTTPError as exc:
        return exc.code, {}, exc.headers


def test_agent_session_scopes_exclude_findings_read():
    assert "findings:read" not in main.AGENT_SESSION_SCOPES
    assert "findings:read" in main.AGENT_API_SCOPES


@pytest.mark.parametrize("sub", ["findings", "surface"])
def test_agent_findings_endpoint_forbidden_for_member_session(http, agent_program, sub):
    path = f"/api/agent/programs/{agent_program}/{sub}"
    assert http.call(path, http.member)[0] == 403
    assert http.call(path, http.admin)[0] == 200


def test_agent_assets_member_session_hides_findings(http, agent_program):
    path = f"/api/agent/programs/{agent_program}/assets"
    _, member, _ = http.call(path, http.member)
    assert member["assets"]
    for rec in member["assets"]:
        assert rec["findings"] == {"nuclei": 0, "nikto": 0}
        assert sum(rec["severity_counts"].values()) == 0
    _, admin, _ = http.call(path, http.admin)
    rec = admin["assets"][0]
    assert rec["findings"] == {"nuclei": 2, "nikto": 1}
    assert sum(rec["severity_counts"].values()) == 3


def test_agent_assets_with_findings_filter_ignored_for_member(http, agent_program):
    path = f"/api/agent/programs/{agent_program}/assets?with_findings=true"
    _, member, _ = http.call(path, http.member)
    assert [a["host"] for a in member["assets"]] == ["www." + _AGENT_DOMAIN]


def test_agent_status_member_session_hides_vuln_counts(http, agent_program):
    path = f"/api/agent/programs/{agent_program}/status"
    _, member, _ = http.call(path, http.member)
    assert sum(member["severity_totals"].values()) == 0
    tgt = member["targets"][0]
    assert tgt["counts"]["findings"] == 0
    assert tgt["counts"]["js_secrets"] == 1
    assert member["totals"]["findings"] == 1  # js-secret only
    _, admin, _ = http.call(path, http.admin)
    assert admin["targets"][0]["counts"]["findings"] == 3
    assert admin["totals"]["findings"] == 4
    assert sum(admin["severity_totals"].values()) == 3


def test_agent_endpoints_still_open_to_member(http, agent_program):
    status, body, _ = http.call(f"/api/agent/programs/{agent_program}/endpoints", http.member)
    assert status == 200 and body["endpoints"]


def test_agent_principal_can_see_vulns_predicate():
    assert main.agent_principal_can_see_vulns({"type": "api_key"}) is True
    assert main.agent_principal_can_see_vulns({"type": "session", "is_admin": True}) is True
    assert main.agent_principal_can_see_vulns({"type": "session", "is_admin": False}) is False
    assert main.agent_principal_can_see_vulns(None) is False


# ---- Task 6: client-side hiding of nuclei/nikto panels for members ----

def test_index_html_declares_admin_flag():
    html = main.INDEX_HTML
    assert "let currentUserIsAdmin = false;" in html
    assert "currentUserIsAdmin = !!(data.user && data.user.is_admin)" in html


def test_index_html_guards_vuln_panels_with_is_admin():
    html = main.INDEX_HTML
    # overview Findings column (header + cell)
    assert "${currentUserIsAdmin ? `<td>${findingsCount}</td>` : ''}" in html
    assert "${currentUserIsAdmin ? '<th>Findings</th>' : ''}" in html
    # subdomain table nuclei/nikto cells + headers
    assert "${currentUserIsAdmin ? `<td>${nucleiBits}</td>" in html
    assert "<td>${escapeHtml(niktoText)}</td>` : ''}" in html
    assert "${currentUserIsAdmin ? '<th>Nuclei</th><th>Nikto</th>' : ''}" in html
    # scan-status badges stay unconditional
    assert "<span class=\"badge\">nuclei: ${flags.nuclei_done ? '✅' : '⏳'}</span>" in html
    assert "<span class=\"badge\">nikto: ${flags.nikto_done ? '✅' : '⏳'}</span>" in html


def test_index_html_guards_report_detail_vuln_ui():
    html = main.INDEX_HTML
    assert "${currentUserIsAdmin ? nucleiHtml : ''}" in html
    assert "${currentUserIsAdmin ? niktoHtml : ''}" in html
    assert "${currentUserIsAdmin ? severityFlag : ''}" in html
    assert "${currentUserIsAdmin ? `<span>Findings <span class=\"stat\">" in html
    assert "${currentUserIsAdmin ? `\n        <div>\n          <label" in html  # severity filter
    assert "${currentUserIsAdmin ? `<label" in html  # has-findings filter
    for lab, var in (("Max severity (Overall)", "maxSeverityFlag"),
                     ("Highest Nuclei", "maxNucleiSeverityFlag"),
                     ("Highest Nikto", "maxNiktoSeverityFlag")):
        i = html.index(f'<div class="label">{lab}</div>')
        assert html[:i].rstrip().endswith("${currentUserIsAdmin ? `<div class=\"report-stat\">")


def test_index_html_guards_report_drilldown_findings_tables():
    html = main.INDEX_HTML
    assert "const nucleiContent = !currentUserIsAdmin ? ''" in html
    assert "const niktoContent = !currentUserIsAdmin ? ''" in html
    assert "${currentUserIsAdmin ? renderCollapsibleSection('nuclei'" in html
    assert "${currentUserIsAdmin ? renderCollapsibleSection('nikto'" in html
    for lab in ("Nuclei findings", "Nikto findings", "Pending nuclei", "Pending nikto"):
        i = html.index(f'<div class="label">{lab}</div>')
        assert html[:i].rstrip().endswith("${currentUserIsAdmin ? `<div class=\"report-stat\">")
    assert "${currentUserIsAdmin ? `<th data-sort-key=\"nuclei\"" in html
    assert "${currentUserIsAdmin ? `<td data-sort-value=\"${row.nucleiCount}\"" in html
    assert "colspan=\"${currentUserIsAdmin ? 8 : 6}\"" in html
    assert "if (currentUserIsAdmin) {\n    makeSortable(detail.querySelector('#nuclei-table'));" in html
    # subdomains table sort stays unconditional
    assert "\n  makeSortable(detail.querySelector('#subdomains-table'));" in html


# ---- Final-review fixes ----

def test_results_case_variant_blocked_for_member_admin_ok(http):
    # Seed lowercase files with a secret; mixed-case request must not reach them
    # on case-insensitive filesystems (macOS/APFS).
    (main.DATA_DIR / "nuclei_x.json").write_text('{"secret": "NUCLEI-SECRET"}')
    (main.DATA_DIR / "nikto_x.json").write_text('{"secret": "NIKTO-SECRET"}')
    for path in ("/results/httpx_/../NUCLEI_x.json", "/results/httpx_/../NIKTO_x.json",
                 "/results/ffuf_/../NUCLEI_x.json"):
        status, body = _bypass_status(http, path)
        assert status in (403, 404), path
        assert "SECRET" not in body, path
    status, _, _ = http.call("/results/nuclei_x.json", http.admin)
    assert status == 200


def test_state_api_summary_default_strips_vulns_for_member(http):
    # Default dashboard path: no full=true (summary payload).
    _, member, _ = http.call("/api/state", http.member)
    blob = json.dumps(member)
    assert "jenkins-panel" not in blob
    assert "Directory indexing found" not in blob
    sub = member["targets"][_DOMAIN]["subdomains"].get(_SUB)
    if sub is not None:
        assert "nuclei" not in sub and "nikto" not in sub
    _, admin, _ = http.call("/api/state", http.admin)
    asub = admin["targets"][_DOMAIN]["subdomains"][_SUB]
    assert asub.get("nuclei") and asub.get("nikto")


def test_standalone_detail_pages_guard_vuln_sections_with_is_admin():
    dom = main.generate_domain_detail_page("example.com")
    sub = main.generate_subdomain_detail_page("example.com", "a.example.com")
    for page in (dom, sub):
        assert "let isAdmin = false;" in page
        assert "fetch('/api/auth/user')" in page
        assert "isAdmin = !!(data.success && data.user && data.user.is_admin)" in page
    # Domain page: stat cards, findings header and cell are conditional
    gate = dom.index("${isAdmin ? `")
    for needle in ("Nuclei Findings</div>", "Nikto Findings</div>", "Max Severity</div>"):
        assert dom.index(needle) > gate
    assert "${isAdmin ? '<th>Findings</th>' : ''}" in dom
    assert "${isAdmin ? `<td>${findings > 0" in dom
    # Subdomain page: both findings sections sit inside an `if (isAdmin)` block
    start = sub.index("if (isAdmin) {")
    end = sub.index("Discovered URLs/Endpoints section")
    guarded = sub[start:end]
    assert "Nuclei Findings (" in guarded and "Nikto Findings (" in guarded
    assert "Nuclei Findings (" not in sub[:start] and "Nikto Findings (" not in sub[end:]
    # Scan-status badges stay visible to everyone
    assert "nuclei_done: 'Nuclei'" in dom and "nikto_done: 'Nikto'" in dom


# ---- Agent API-KEY principal still gets full findings ----

def test_agent_api_key_principal_sees_full_findings(http, agent_program):
    ok, _, rec = main.create_agent_api_key(
        "vv-key", ["findings:read", "assets:read", "programs:read"], None, None, "vv-admin")
    assert ok, rec
    key = rec["api_key"]

    def kcall(path):
        req = urllib.request.Request(http.base + path, method="GET")
        req.add_header("Authorization", f"Bearer {key}")
        try:
            with urllib.request.urlopen(req) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            return exc.code, {}

    status, assets = kcall(f"/api/agent/programs/{agent_program}/assets")
    assert status == 200
    r = assets["assets"][0]
    assert r["findings"] == {"nuclei": 2, "nikto": 1}
    assert sum(r["severity_counts"].values()) == 3

    status, st = kcall(f"/api/agent/programs/{agent_program}/status")
    assert status == 200
    assert sum(st["severity_totals"].values()) == 3

    status, fnd = kcall(f"/api/agent/programs/{agent_program}/findings")
    assert status == 200
    assert "t1" in json.dumps(fnd)
