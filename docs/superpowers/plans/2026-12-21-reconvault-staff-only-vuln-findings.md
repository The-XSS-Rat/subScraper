# Reconvault — staff-only vulnerability findings (nuclei + nikto) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Non-admin ("member") logged-in users of Reconvault's dashboard see the whole recon surface except nuclei and nikto output, which stays admin ("staff") only, enforced server-side at every door.

**Architecture:** One predicate `viewer_can_see_vulns(user)` (= `is_admin`) and a small family of pure strip helpers; every JSON/data emitter passes member output through a strip; the two raw doors (DB viewer, raw `/results/` nuclei/nikto files) become admin-only; the agent API drops `findings:read` for member sessions; the dashboard hides the panels client-side. Single file `main.py` (stdlib `http.server`).

**Tech Stack:** Python 3 stdlib, `http.server`, SQLite; `pytest` test suite.

**Spec:** docs/superpowers/specs/2026-12-21-reconvault-staff-only-vuln-findings-design.md

## Global Constraints

- `python` is NOT on PATH — run tests with bare `pytest`.
- Match the existing code's US spelling and style (e.g. "optimization", "behavior").
- Add zero new regressions. Baseline: ~39 pre-existing unrelated failures (tool-wrapper tests), 2 skipped — those stay, nothing new fails.
- Visibility gate only: do NOT change how scans run, how results are stored, or what admins see. Stripping must never mutate on-disk state or the shared state-payload cache (always work on a copy).
- Hide **only** `nuclei` and `nikto`. Leave takeover, CORS, and JS-secret findings visible to members. Leave scan-status badges (`nuclei_done`/`nikto_done`) visible.
- "Member" = authenticated user with `is_admin` false. "Staff" = `is_admin` true. No new role system.
- This lands on its own branch off `main` in its own worktree (created via superpowers:using-git-worktrees at execution start), separate from the open idle-rescan PR #89. First commit on that branch adds the design doc and this plan.
- **Test harness for handler/route tests:** reuse the pattern in `test_agent_api.py` — the `api` fixture spins up a real `ThreadingHTTPServer` on an isolated temp data dir, `main.create_user(name, pw, is_admin)` makes admin vs member users, `main.create_session(main.authenticate_user(name, pw))` returns a session token passed as `cookie=` to a `call(method, path, body=None, key=None, cookie=None) -> (status, json)` client, and it already seeds a subdomain's `nuclei` list. New authenticated tests create one admin session and one member session and assert on the responses.

## Review Focus

- **Cache/ETag cross-viewer leak:** `/api/state` serves a cached payload with an ETag and a 304 fast-path keyed only by `full`. A member must never receive (or 304-match) an admin-cached payload. → pinned in Task 2 (viewer-varied ETag + stripped copy).
- **Mutation of shared state/cache:** stripping in place would poison the cache so a later admin request loses findings, or corrupt `load_state()`. → pinned in Task 1 (helpers deep-copy) and exercised in Task 2 (admin request after a member request still has findings).
- **Agent API member session:** `AGENT_SESSION_SCOPES` currently grants `findings:read`, so a member browser session can read nuclei/nikto via `/api/agent/.../findings`, `/surface`, and finding counts on `/assets`. → pinned in Task 5.
- **Over-broad raw-file lock:** locking `/results/` must still let members fetch `httpx_*`/`ffuf_*` (not vuln scanners). → pinned in Task 4.
- **A missed emitter:** a data path not in the door checklist silently leaks. → the final whole-branch review checks the checklist in §design; each task below names its exact doors.

---

### Task 1: Predicate + strip helpers (pure functions)

**Files:**
- Modify: `main.py` (add helpers near `public_state`, ~main.py:4193)
- Test: `test_vuln_visibility.py` (new)

**Interfaces:**
- Produces:
  - `viewer_can_see_vulns(user: Optional[Dict[str, Any]]) -> bool` — `True` iff `user` and `user.get("is_admin")`.
  - `strip_subdomain_vulns(entry: Dict[str, Any]) -> Dict[str, Any]` — returns a shallow copy of one subdomain dict with `"nuclei"` and `"nikto"` keys removed.
  - `strip_target_vulns(target: Dict[str, Any]) -> Dict[str, Any]` — deep copy of a target with every `subdomains[*]` run through `strip_subdomain_vulns`.
  - `strip_state_payload_vulns(payload: Dict[str, Any]) -> Dict[str, Any]` — deep copy of a state payload: every `targets[*]` stripped as above, and every entry in `recent_rescans` has `"nuclei_delta"` removed. Leaves `brain_suggestion`, takeover/cors/js, and scan-status flags untouched.

- [ ] **Step 1: Write failing tests** in `test_vuln_visibility.py`:
  - `test_predicate_admin_true_member_false_anon_false`
  - `test_strip_subdomain_removes_only_nuclei_nikto` — asserts `nuclei`/`nikto` gone, `httpx`/`screenshot`/`takeover`/`cors`/`js` kept.
  - `test_strip_target_does_not_mutate_input` — original target still has findings after call.
  - `test_strip_state_payload_strips_all_targets_and_rescan_delta` — nested targets stripped; each `recent_rescans[i]` lost `nuclei_delta` but kept other keys; `brain_suggestion` untouched.

- [ ] **Step 2: Run tests, verify they fail** — `pytest test_vuln_visibility.py -v` → fail (helpers undefined).

- [ ] **Step 3: Implement the four functions** in `main.py`. Use `copy.deepcopy` for the target/state helpers (`import copy` is already present — verify; add if not). Guard every `.get`/iteration against non-dict/non-list values (findings payloads vary).

- [ ] **Step 4: Run tests, verify pass.**

- [ ] **Step 5: Commit** — `git add main.py test_vuln_visibility.py && git commit`.

---

### Task 2: Gate the JSON data APIs (`/api/state`, `/api/domain`, `/api/subdomain`)

**Files:**
- Modify: `main.py` — handlers at ~main.py:20601 (`/api/state`), ~20509 (`/api/domain/`), ~20527 (`/api/subdomain/`)
- Test: `test_vuln_visibility.py`

**Interfaces:**
- Consumes Task 1 helpers. Each handler already has `user` from `_require_auth()` (via `do_GET`); if not directly in scope, call `self._get_current_user()`.

- [ ] **Step 1: Write failing tests** — a seeded state with a subdomain carrying nuclei+nikto. Using the project's existing HTTP-handler test pattern (see how other `test_*` files exercise handlers; reuse their harness):
  - `test_state_api_strips_vulns_for_member` / `test_state_api_keeps_vulns_for_admin`
  - `test_state_api_admin_unaffected_after_member_request` (cache not poisoned)
  - `test_state_api_member_etag_differs_from_admin` (no 304 cross-match)
  - `test_domain_api_member_stripped_admin_full`
  - `test_subdomain_api_member_stripped_admin_full`

- [ ] **Step 2: Run tests, verify fail.**

- [ ] **Step 3: Implement.**
  - `/api/state`: after obtaining `payload` (both the cached and the paginated branches), if `not viewer_can_see_vulns(user)`, set `payload = strip_state_payload_vulns(payload)` (this copies — never strip the cached object in place) and, on the cached branch, derive a member ETag `etag = etag + ":member"` so the `If-None-Match`/304 compare stays correct per viewer. Admins keep the existing path byte-for-byte.
  - `/api/domain/<d>`: if member, send `strip_target_vulns(target)` instead of `target`.
  - `/api/subdomain/<d>/<s>`: if member, send `strip_subdomain_vulns(sub_data)` instead of `sub_data`.

- [ ] **Step 4: Run tests, verify pass; run full suite** — `pytest -q`; confirm only pre-existing failures remain.

- [ ] **Step 5: Commit.**

---

### Task 3: Gate the exports (`/api/export/state`, `/api/export/csv`, `/api/export/subdomains/csv`)

**Files:**
- Modify: `main.py` — `build_targets_csv`, `export_subdomains_csv`, and the export handlers at ~main.py:20866
- Test: `test_vuln_visibility.py`

**Interfaces:**
- Consumes Task 1 `strip_state_payload_vulns`. Add a keyword to the CSV builders: `build_targets_csv(state, include_vulns: bool = True)` and `export_subdomains_csv(state, filters, include_vulns: bool = True)`.

- [ ] **Step 1: Write failing tests:**
  - `test_export_state_member_has_no_findings` (JSON export stripped for member, full for admin).
  - `test_export_csv_member_omits_finding_columns` — member CSV has no `nuclei_findings`/`nikto_findings` columns; admin CSV still has them.
  - `test_export_subdomains_csv_member_omits_finding_columns`.
  - (`export_subdomains_txt` unchanged — hostnames only; add `test_export_subdomains_txt_unchanged` asserting it is identical for member and admin.)

- [ ] **Step 2: Run tests, verify fail.**

- [ ] **Step 3: Implement.**
  - `/api/export/state`: member → `json.dumps(strip_state_payload_vulns(public_state(load_state())))`.
  - `build_targets_csv` / `export_subdomains_csv`: when `include_vulns` is False, drop the `nuclei_findings` and `nikto_findings` header cells and their row values (keep every other column); handlers pass `include_vulns=viewer_can_see_vulns(user)`.

- [ ] **Step 4: Run tests + full suite, verify.**

- [ ] **Step 5: Commit.**

---

### Task 4: Lock the raw doors (DB viewer + raw nuclei/nikto result files)

**Files:**
- Modify: `main.py` — DB viewer handlers at ~main.py:20922 (`/api/db/tables`) and ~20945 (`/api/db/table/`), and `/results/` handler at ~20785
- Test: `test_vuln_visibility.py`

- [ ] **Step 1: Write failing tests:**
  - `test_db_viewer_tables_forbidden_for_member` / `_ok_for_admin` (403 vs 200).
  - `test_db_viewer_table_rows_forbidden_for_member`.
  - `test_results_nuclei_file_forbidden_for_member` / `_ok_for_admin`.
  - `test_results_nikto_file_forbidden_for_member`.
  - `test_results_httpx_file_still_ok_for_member` (member keeps non-vuln raw files).

- [ ] **Step 2: Run tests, verify fail.**

- [ ] **Step 3: Implement.**
  - DB viewer: at the top of both `/api/db/...` branches, `if not self._require_admin(): return` (it already sends the 403/login). (`do_GET`'s earlier `_require_auth` still runs; this narrows to admin.)
  - `/results/`: after computing `rel_path`, if it starts with `nuclei_` or `nikto_` and the current user is not admin, send 403. `httpx_`/`ffuf_` prefixes stay allowed for members. Keep the existing prefix/`.json`/path-traversal checks.

- [ ] **Step 4: Run tests + full suite, verify.**

- [ ] **Step 5: Commit.**

---

### Task 5: Gate the agent API for member sessions

**Files:**
- Modify: `main.py` — `AGENT_SESSION_SCOPES` (~main.py:18898), the asset-record builder that emits `findings`/`severity_counts` (~main.py:19673), and `_agent_principal` (~20158) if a session flag is needed there
- Test: `test_vuln_visibility.py`

**Interfaces:**
- Consumes the `principal` dict already built by `_agent_principal` (carries `type` and `is_admin`). API-key principals are unaffected (the agent API is a deliberate machine interface for bug-bounty agents and keeps full findings).

- [ ] **Step 1: Write failing tests:**
  - `test_agent_session_scopes_exclude_findings_read` — `findings:read` not in `AGENT_SESSION_SCOPES`; still in `AGENT_API_SCOPES`.
  - `test_agent_assets_member_session_zeroes_findings` — asset records for a non-admin session have `findings.nuclei == 0`, `findings.nikto == 0` and no nuclei/nikto severity; admin session unchanged.
  - `test_agent_findings_endpoint_forbidden_for_member_session` — a member session hitting `/api/agent/programs/<id>/findings` is 403 (lacks scope); admin session ok. (Reuse the project's agent-API test harness if one exists.)

- [ ] **Step 2: Run tests, verify fail.**

- [ ] **Step 3: Implement.**
  - Remove `"findings:read"` from `AGENT_SESSION_SCOPES` (leave `AGENT_API_SCOPES` and all API-key behavior untouched). This 403s member sessions on the `findings` and `surface` endpoints.
  - In the asset-record builder, thread the principal (or an `include_vulns` bool) so that for a non-admin **session** principal the record's `findings` nuclei/nikto counts are zeroed and `severity_counts` is computed without nuclei/nikto (pass empty lists). API-key and admin principals keep current output.

- [ ] **Step 4: Run tests + full suite, verify.**

- [ ] **Step 5: Commit.**

---

### Task 6: Hide the panels client-side for members

**Files:**
- Modify: `main.py` — dashboard JS in the `INDEX_HTML` string: overview table nuclei/nikto columns + findings count (~main.py:12285, ~12432–12446), subdomain-detail "Nuclei/Nikto Findings" sections (~13322–13390), rescan-changes nuclei-delta cell (~12201–12208). The JS already has `is_admin` from `/api/auth/user` (see ~10904).
- Test: `test_vuln_visibility.py` (static assertion)

**Interfaces:**
- Consumes the client's existing `is_admin` flag. Gate rendering so members don't see empty "No findings" shells or nuclei/nikto column headers.

- [ ] **Step 1: Write a failing test** — `test_index_html_guards_vuln_panels_with_is_admin`: assert the nuclei/nikto render sites in `INDEX_HTML` are wrapped in an `is_admin` guard (e.g. the rendered markup for findings columns/sections is only produced when the client admin flag is true). Keep it a structural assertion (the gate exists), since full DOM testing isn't set up.

- [ ] **Step 2: Run test, verify fail.**

- [ ] **Step 3: Implement** — wrap the nuclei/nikto column/section/delta rendering in `if (isAdmin) { ... }` (or omit the cells/headers when `!isAdmin`), using the admin flag the client already holds. Server-side strip (Tasks 2–5) remains the real gate; this only tidies the member view.

- [ ] **Step 4: Run test + full suite, verify.**

- [ ] **Step 5: Commit.**

---

## Out of scope (explicit)

- `generate_html_dashboard` / `dashboard.html` (~main.py:8719, `HTML_DASHBOARD_FILE`): a local operator artifact written to `DATA_DIR`, **not** served by any HTTP route — a member cannot fetch it, so no gate needed. If it is ever web-served, it becomes a new door.
- Scan-status badges (`nuclei_done`/`nikto_done`): reveal no findings — kept for members.
- takeover / CORS / JS-secret findings: kept for members by decision.

## Post-implementation (after the last task)

- Run the full suite once more: `pytest -q`. Expected: all green except the ~39 pre-existing unrelated failures (+2 skipped); zero new failures.
- Whole-branch review walks the door checklist in the design doc §2–3 and confirms no nuclei/nikto emitter was missed and no strip mutates shared state.

## Deploy (Wesley runs — not part of implementation)

- Create non-admin users for the member audience (`is_admin=0`); admins are unchanged.
- Open the PR to `main` (separate from #89).
