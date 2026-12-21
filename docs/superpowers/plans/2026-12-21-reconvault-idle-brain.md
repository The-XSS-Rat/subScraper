# Reconvault idle re-scan + brain suggestions — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** During idle moments, Reconvault force-re-scans the stalest target (diffing results to surface what changed) and periodically asks the brain — via a new machine-auth endpoint on the admin site — for a suggest-only next move, never preempting member work.

**Architecture:** A single new daemon thread in subScraper's `main.py` (built like `dynamic_mode_worker_loop`) runs one decision tick per poll: when the box has been idle for N consecutive polls, it force-re-scans the oldest stale target (clearing per-step `*_done` flags so the idempotent pipeline actually re-runs, then diffing a before/after snapshot) and, on its own slow cadence, calls the admin brain and stores a suggestion. The brain is reached through a new machine-authenticated route on the admin site modelled on `app/api/ledger/v1/intake` (service cert at the ingress + per-sender bearer token), which calls the existing `askBrain`.

**Tech Stack:** subScraper — Python 3, single-file `main.py`, stdlib only (`threading`, `urllib.request`, `hmac`/`hashlib` already imported), pytest `test_*.py`. Admin site — Next.js/TypeScript route handlers, `node --test tests/*.test.mjs`.

**Spec:** `docs/superpowers/specs/2026-12-21-reconvault-idle-brain-design.md`

## Global Constraints

- subScraper stays a single `main.py`; **no new Python dependencies** (stdlib only).
- **Idle work must never preempt member work.** Re-scan only when `MAX_RUNNING_JOBS > 1` and the box is idle; any member job seen resets the idle counter to zero.
- All new behaviour is **default-off** via `config` flags (free-form key/value store, `save_config` `main.py:3149`; no schema registration).
- Brain inputs carry target hostnames + ages + a few flags only — **no member PII**.
- Admin site: the new route **authenticates by bearer token, ignores cookies**, is confined by `proxy.ts`, and audits **lengths/counts only — never the question or answer text** (matches `lib/brain-routes.ts` and the ledger route).
- British spelling in any user-facing copy on the admin side.
- Commit messages end with: `Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>`

## Review Focus

- **Member job queued while an auto re-scan is considered or running** → it must get the free slot; idle re-scan runs only with a spare slot, and a member job resets the idle counter. (Tasks 1, 5)
- **Admin brain unreachable / times out / returns non-ok** → Reconvault degrades silently, no retry storm, no crash. (Task 7)
- **Target with missing or malformed `completed_at`** → staleness picker skips it, never throws. (Task 2)
- **Only one worker slot (`MAX_RUNNING_JOBS == 1`)** → watcher performs no re-scans at all. (Task 5)
- **Oversize or non-JSON body at the admin endpoint, or a bad/missing token** → 413 / 400 / 401 and the brain is never called. (Task 6)

---

## Part A — subScraper idle re-scan (shippable on its own)

### Task 1: Idle detection

**Files:**
- Modify: `main.py`
- Test: `test_idle_watcher.py`

**Interfaces:**
- Produces: `recon_is_idle() -> bool` (True iff `len(JOB_QUEUE) == 0` and no entry in `RUNNING_JOBS` is active, read under `JOB_LOCK`); `class IdleCounter` with `observe(idle: bool) -> int` returning the current consecutive-idle count (resets to 0 on `False`).

- [ ] **Step 1: Write the failing tests** in `test_idle_watcher.py`

```python
def test_idle_true_when_queue_empty_and_nothing_running(monkeypatch): ...
    # empty JOB_QUEUE, empty RUNNING_JOBS -> recon_is_idle() is True
def test_idle_false_when_a_job_is_running(monkeypatch): ...
    # one active RUNNING_JOBS entry -> recon_is_idle() is False
def test_counter_resets_on_activity():
    c = IdleCounter()
    assert c.observe(True) == 1 and c.observe(True) == 2
    assert c.observe(False) == 0 and c.observe(True) == 1
```

- [ ] **Step 2: Run to verify they fail** — `pytest test_idle_watcher.py -v` → FAIL (names not defined)
- [ ] **Step 3: Implement** `recon_is_idle()` and `IdleCounter` in `main.py` near the other job-queue helpers (around `main.py:351`–`:360`). `recon_is_idle` acquires `JOB_LOCK`; "active" means the same running-state check `count_active_jobs_locked()` uses.
- [ ] **Step 4: Run to verify they pass** — `pytest test_idle_watcher.py -v` → PASS
- [ ] **Step 5: Commit** — `git add main.py test_idle_watcher.py && git commit`

### Task 2: Stalest-target selection

**Files:**
- Modify: `main.py`
- Test: `test_idle_rescan.py`

**Interfaces:**
- Consumes: the `completed_jobs`/`targets` tables (via a new reader).
- Produces: `max_completed_at_by_domain() -> Dict[str, str]` (one latest ISO timestamp per domain, from `MAX(completed_at)`); `pick_stalest_domain(latest_by_domain: Dict[str,str], active_domains: set[str], freshness_days: int, now: datetime) -> Optional[str]` (pure: oldest domain whose age ≥ `freshness_days`, skipping `active_domains` and any unparseable/missing timestamp; None if none qualify).

- [ ] **Step 1: Write the failing tests** in `test_idle_rescan.py`

```python
def test_picks_oldest_past_freshness():
    now = datetime(2026,12,21,tzinfo=timezone.utc)
    latest = {"a.com":"2026-12-20T...","b.com":"2026-11-01T...","c.com":"2026-12-19T..."}
    assert pick_stalest_domain(latest, set(), 7, now) == "b.com"
def test_skips_active_and_fresh():
    # the oldest is in active_domains -> next-oldest-stale returned
def test_none_when_all_fresh():
    assert pick_stalest_domain({"a.com": recent}, set(), 7, now) is None
def test_malformed_timestamp_skipped():
    assert pick_stalest_domain({"a.com": "not-a-date"}, set(), 7, now) is None
```

- [ ] **Step 2: Run to verify they fail** — `pytest test_idle_rescan.py -v` → FAIL
- [ ] **Step 3: Implement** both functions in `main.py`. `max_completed_at_by_domain` runs `SELECT domain, MAX(completed_at) FROM completed_jobs GROUP BY domain` (the `completed_jobs` schema has `domain` + `completed_at`, `main.py:674`); `pick_stalest_domain` is pure, wraps timestamp parsing in try/except and skips on failure.
- [ ] **Step 4: Run to verify they pass** → PASS
- [ ] **Step 5: Commit**

### Task 3: Forced re-scan (clear flags + enqueue)

**Files:**
- Modify: `main.py`
- Test: `test_idle_rescan.py`

**Interfaces:**
- Consumes: `load_state(domain)` (`main.py:3752`), `save_state(state)` (`:3903`), `ensure_target_state(state, domain)` (`:7982`), `start_pipeline_job(domain, wordlist, skip_nikto, interval)` (`:16361`).
- Produces: `force_rescan(domain: str) -> Tuple[bool, str]` — resets every `*_done` flag on the target to `False`, persists, then calls `start_pipeline_job(domain, wordlist=None, skip_nikto=<target's stored value or default>, interval=None)` and returns its result; `RescanRateLimiter(max_per_hour: int)` with `allow(now) -> bool`.

- [ ] **Step 1: Write the failing tests**

```python
def test_force_rescan_clears_all_done_flags(tmp_recon_db):
    # seed a target whose flags are all True -> after force_rescan, load_state shows every *_done False
def test_force_rescan_enqueues(monkeypatch):
    # monkeypatch start_pipeline_job to record the call; assert it is called once with the domain
def test_rate_limiter_blocks_beyond_cap():
    r = RescanRateLimiter(2)
    assert r.allow(t0) and r.allow(t0) and not r.allow(t0)
    assert r.allow(t0 + 3601s)  # window rolled
```

- [ ] **Step 2: Run to verify they fail** → FAIL
- [ ] **Step 3: Implement.** `force_rescan` loads the target, iterates the flag dict setting each `*_done` key to `False` (use `ensure_target_state` to get the full key set), `save_state`, then enqueues. Guard with the dedup `start_pipeline_job` already enforces (`:16375`).
- [ ] **Step 4: Run to verify they pass** → PASS
- [ ] **Step 5: Commit**

### Task 4: Result snapshot + diff + change record

**Files:**
- Modify: `main.py`
- Test: `test_rescan_diff.py`

**Interfaces:**
- Produces: `snapshot_target(domain: str) -> dict` (compact: `{subdomains: {name: {status_code, title}}, takeover: [...], nuclei_count, cors: [...]}` from `load_state`); `diff_snapshots(before: dict, after: dict) -> dict` (pure: `{subdomains_added: [...], subdomains_removed: [...], status_changes: [...], new_takeovers: [...], nuclei_delta: int}`, empty lists/0 when nothing changed); `record_rescan_change(domain, change, when)` + `recent_rescan_changes(limit=20) -> List[dict]` (persisted to a small store — reuse a `recon_data` JSON/table path; builder's choice of exact store).

- [ ] **Step 1: Write the failing tests**

```python
def test_diff_detects_added_and_removed_subdomains(): ...
def test_diff_detects_status_change(): ...   # 200 -> 403 on same host
def test_diff_empty_when_identical():
    assert diff_snapshots(s, s) == {empty record}
def test_record_and_read_back(tmp_store):
    record_rescan_change("a.com", change, now); assert recent_rescan_changes()[0]["domain"] == "a.com"
```

- [ ] **Step 2: Run to verify they fail** → FAIL
- [ ] **Step 3: Implement** the three functions. `snapshot_target` reads the same summarised fields the state payload uses (`summarize_takeover`/`summarize_cors` exist); `diff_snapshots` is pure set/dict comparison.
- [ ] **Step 4: Run to verify they pass** → PASS
- [ ] **Step 5: Commit**

### Task 5: Idle watcher worker loop

**Files:**
- Modify: `main.py`
- Test: `test_idle_watcher.py`

**Interfaces:**
- Consumes: Tasks 1–4; config flags `idle_rescan_enabled`, `idle_rescan_freshness_days` (7), `idle_watcher_poll_interval` (120), `idle_confirm_polls` (3), `idle_rescan_max_per_hour` (2), plus `MAX_RUNNING_JOBS`.
- Produces: `idle_watcher_tick(ctx) -> Optional[str]` (one decision cycle; returns the domain it re-scanned, or None); a module-level `PENDING_RESCANS: Dict[str, dict]` (domain → before-snapshot) so the diff is reconciled by polling, not by a pipeline callback; `idle_watcher_worker_loop()`, `start_idle_watcher_worker()`, `stop_idle_watcher_worker()`.

- [ ] **Step 1: Write the failing tests**

```python
def test_tick_rescans_when_idle_stale_and_slot(monkeypatch):
    # idle confirmed, MAX_RUNNING_JOBS=2, a stale target -> idle_watcher_tick returns that domain; force_rescan called
def test_tick_noop_single_slot(monkeypatch):
    # same setup but MAX_RUNNING_JOBS=1 -> returns None, force_rescan NOT called
def test_tick_noop_until_confirm_polls(monkeypatch):
    # idle for < idle_confirm_polls -> None; member job mid-way resets and prevents a rescan
def test_tick_respects_rate_limit(monkeypatch):
    # after idle_rescan_max_per_hour rescans in the window -> None
def test_tick_disabled_flag(monkeypatch):
    # idle_rescan_enabled False -> always None
def test_tick_reconciles_completed_rescan(monkeypatch):
    # a domain in PENDING_RESCANS that is no longer running/queued -> tick takes an after-snapshot,
    # calls diff_snapshots + record_rescan_change, and clears it from PENDING_RESCANS
```

- [ ] **Step 2: Run to verify they fail** → FAIL
- [ ] **Step 3: Implement.** Each `idle_watcher_tick` first **reconciles**: for any domain in `PENDING_RESCANS` no longer in `RUNNING_JOBS`/`JOB_QUEUE`, take an after-`snapshot_target`, `diff_snapshots(before, after)`, `record_rescan_change`, and drop it from `PENDING_RESCANS`. Then it decides a new re-scan, in order: enabled? → `MAX_RUNNING_JOBS > 1`? → `recon_is_idle()` counted to `idle_confirm_polls`? → rate-limiter allows? → nothing already pending? → `pick_stalest_domain(...)` non-None? If all pass, store `PENDING_RESCANS[domain] = snapshot_target(domain)` then `force_rescan(domain)`. The loop mirrors `dynamic_mode_worker_loop` (`main.py:2566`): poll, tick, sleep `idle_watcher_poll_interval`. Wire `start_/stop_idle_watcher_worker` into the config-apply block beside dynamic-mode/auto-backup (`main.py:1723`).
- [ ] **Step 4: Run to verify they pass** → PASS
- [ ] **Step 5: Commit**

> **Part A ships here:** idle re-scan with diff/notify is complete and testable without the brain.

---

## Part B — admin-site machine brain endpoint

### Task 6: `app/api/brain/v1/suggest` machine route

**Files:**
- Create: `app/api/brain/v1/suggest/route.ts`
- Modify: `lib/server/config.ts` (register the new service-API path)
- Test: `tests/brain-suggest-route.test.mjs`

**Interfaces:**
- Consumes: `askBrain(question: string, by?: number)` (`lib/server/brain.ts:596`; returns `BrainResult<Ask>` with `.ok`, `.value.status`, `.value.answer/used`), `brainDeadline()` (`:33`), `audit(...)`, `crypto.timingSafeEqual`; the `proxy.ts` confinement via `isServiceApi(path)` + `pathRefusal(device, path)` (`lib/server/config.ts`).
- Produces: `POST` handler returning `{ ok: true, suggestion: string, detail?: string }` on success, `{ ok: false, code }` with status 401/400/413/503/500 otherwise.

- [ ] **Step 1: Write the failing tests** in `tests/brain-suggest-route.test.mjs` (pattern: `tests/intake-routes.test.mjs`, using `startFakeCoach`/`COACH_TOKEN` as the fake brain backend and a `reconvault` bearer env)

```javascript
test("valid token + bounded body -> ok with suggestion", ...)   // 200, body.ok true, body.suggestion non-empty
test("missing/bad bearer token -> 401, brain not called", ...)   // fake brain records zero calls
test("body over MAX_BYTES -> 413, brain not called", ...)
test("non-JSON body -> 400", ...)
test("brain backend down -> 5xx with code, no throw", ...)
```

- [ ] **Step 2: Run to verify they fail** — `node --test tests/brain-suggest-route.test.mjs` → FAIL
- [ ] **Step 3: Implement.** Copy the `sender()` bearer check and `MAX_BYTES` guard from `app/api/ledger/v1/intake/route.ts`; `SENDERS = { ADMIN_BRAIN_SUGGEST_TOKEN_RECON: "reconvault" }`. Parse `{ targets: [...] }` (or a prebuilt `question`), compose a single staff question string framing it as "suggest the next target to revisit and why, discovery only", call `askBrain(question, brainDeadline())`, map the result to `{ ok, suggestion }`, audit as `service:reconvault` with counts/lengths only. In `lib/server/config.ts`, add `/api/brain/v1/suggest` to `isServiceApi` and map the `reconvault` service cert to it in `pathRefusal` (same shape as the ledger entry).
- [ ] **Step 4: Run to verify they pass** → PASS
- [ ] **Step 5: Commit** (in the admin-site repo)

---

## Part C — subScraper brain call + surfacing (depends on Task 6's contract)

### Task 7: Brain call helper

**Files:**
- Modify: `main.py`
- Test: `test_brain_call.py`

**Interfaces:**
- Consumes: env `RECON_BRAIN_URL`, `RECON_BRAIN_TOKEN`; config `brain_suggest_min_interval` (21600).
- Produces: `build_brain_summary(targets: List[dict], now) -> dict` (bounded: ≤N targets, each `{host, age_days, flags:[...]}`, strings capped); `brain_suggest_call(summary: dict) -> Optional[dict]` (POSTs JSON to `RECON_BRAIN_URL`, header `Authorization: Bearer <RECON_BRAIN_TOKEN>`, 35 s timeout; returns the parsed `{suggestion, ...}` on HTTP 200 & `ok:true`, else `None`).

- [ ] **Step 1: Write the failing tests** (stub a local `http.server` on `127.0.0.1:0`, point `RECON_BRAIN_URL` at it)

```python
def test_summary_is_bounded(): ...   # over-long host list truncated to the cap; strings clipped
def test_call_returns_suggestion_on_200(stub_ok): ...
def test_call_returns_none_on_401(stub_401): ...
def test_call_returns_none_on_timeout(stub_slow): ...   # no exception propagates
def test_call_sends_bearer_header(stub_echo): ...
```

- [ ] **Step 2: Run to verify they fail** → FAIL
- [ ] **Step 3: Implement** using `urllib.request` with an explicit `timeout=35`; catch `URLError`/`HTTPError`/`socket.timeout`/JSON errors → return `None` and `log(...)`.
- [ ] **Step 4: Run to verify they pass** → PASS
- [ ] **Step 5: Commit**

### Task 8: Brain cadence in the watcher + dashboard data

**Files:**
- Modify: `main.py`
- Test: `test_idle_watcher.py`, `test_dashboard_loads.py`

**Interfaces:**
- Consumes: Task 5 (`idle_watcher_tick`), Task 7 (`brain_suggest_call`/`build_brain_summary`), Task 4 (`recent_rescan_changes`), config `brain_suggest_enabled` (off), `brain_suggest_min_interval`.
- Produces: brain-call branch inside the watcher tick (fires when enabled, idle, and ≥ `brain_suggest_min_interval` since the last call); `latest_brain_suggestion() -> Optional[dict]`; the dashboard state/status JSON gains `brain_suggestion` and `recent_rescans` keys.

- [ ] **Step 1: Write the failing tests**

```python
def test_tick_calls_brain_when_interval_elapsed(monkeypatch): ...   # stores suggestion
def test_tick_skips_brain_within_interval(monkeypatch): ...
def test_tick_skips_brain_when_disabled(monkeypatch): ...
def test_state_payload_exposes_brain_and_rescans(): ...   # keys present (empty allowed)
```

- [ ] **Step 2: Run to verify they fail** → FAIL
- [ ] **Step 3: Implement.** Extend `idle_watcher_tick` with the brain branch (independent of the re-scan branch — a slow tick may do either, both, or neither). Persist the latest suggestion. Add `brain_suggestion` + `recent_rescans` to the state/status payload the dashboard already fetches. The dashboard panel markup/placement is left to the implementer (read-only card + dismiss, following surrounding style); only the JSON contract is pinned here.
- [ ] **Step 4: Run to verify they pass** → PASS
- [ ] **Step 5: Commit**

---

## Deploy (Wesley runs these — not part of implementation)

- subScraper: set `RECON_BRAIN_URL`, `RECON_BRAIN_TOKEN` in the container env; flip `idle_rescan_enabled` / `brain_suggest_enabled` on when ready; raise `MAX_RUNNING_JOBS` (dynamic mode) if idle re-scans are wanted on a single-slot box.
- Admin site: set `ADMIN_BRAIN_SUGGEST_TOKEN_RECON`; issue/trust the `reconvault` service certificate at the ingress for `/api/brain/v1/suggest`; deploy the image (`__version__` bump if the repo convention requires one); run `node --test`.
