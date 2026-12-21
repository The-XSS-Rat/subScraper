# Reconvault idle re-scan + brain suggestions — design

**Date:** 2026-12-21
**Author:** Wesley Thijs (with Claude)
**Repos touched:** `subScraper` (the recon tool, "Reconvault") and the admin site
(`labs-admin/the-xss-rat-laughing-potato`, which owns "the brain").
**Not touched:** `llm-gateway` — the admin brain already holds the gateway client, so
Reconvault talks to the admin brain, not to the gateway directly.

---

## Intent and the why

Reconvault (the subScraper "Recon Command Center") spends most of its life idle. A
member kicks off a handful of targets, the queue drains, and then the box sits doing
nothing while the recon it already gathered quietly goes stale — subdomains come and
go, new endpoints appear, a takeover that wasn't exploitable last month becomes one.

Two things should happen in those dead moments, and only in those dead moments:

1. **Re-scan the stalest targets** so old results don't rot, and **surface what
   changed** since last time — the point of re-scanning is to catch the subdomain that
   appeared or vanished and the finding that turned exploitable.
2. **Ask the brain what a good next move is, from time to time** — a periodic nudge
   ("you haven't looked at `api.acme.com` in three weeks, and it had an unverified
   takeover") surfaced to the member, **not** executed.

The why, in Wesley's words from the kick-off: the tool should make use of its idle
time instead of waiting for the member, keep targets fresh, and occasionally offer a
smart suggestion about where to point it next. It is an explorer and a suggestion box,
in the same spirit as EzAPIReady — **not** an autonomous attack tool.

## Goals

- During genuine idle moments, automatically re-scan the target that has gone longest
  without a scan, oldest first, respecting a configurable freshness window — and **diff
  the new results against the previous ones**, surfacing what changed.
- Periodically call the brain (via the admin site) for a **suggest-only** "what next"
  recommendation, surfaced in the dashboard for the member to act on or dismiss.
- Real member-initiated work always wins: idle activity must never delay, crowd out, or
  compete with a scan the member queued.
- Reuse the tool's existing worker-loop, config-flag, and job-queue machinery rather
  than inventing a parallel scheduler.
- Reach the brain through a **new machine-authenticated endpoint on the admin site**,
  modelled on the admin site's existing `app/api/ledger/v1/intake` service route. No new
  holder of the Anthropic key; no change to the gateway.

## Non-goals

- No change to how individual recon tools run or to the pipeline steps themselves.
- No new outbound dependency on the subScraper side beyond one HTTPS call to the admin
  site (`urllib` + `hmac`/`hashlib` already imported — no new Python packages).
- The brain never gets raw scan data dumps; it gets a compact, bounded summary (target
  names, ages, a few flags), with the "data in tags, never instructions" discipline the
  brain already enforces.
- **No changes to `llm-gateway`.** The admin brain's existing coach-brain client already
  owns the gateway relationship.

## Anti-goals (what would make this a failure even if it technically works)

- **Idle work that steps on real work.** If a member ever notices a scan they queued
  waiting behind an auto re-scan, the feature is wrong.
- **The brain auto-firing scans.** A suggested move that enqueues itself turns a
  suggestion box into an autonomous agent pointing recon tooling at targets with no
  human in the loop. Out of scope and against the ecosystem's philosophy.
- **A re-scan that silently does nothing** (see constraint on step-idempotency) or that
  overwrites prior results with no way to see what changed.
- **A chatty or expensive brain.** Calls that blow the brain's budget, or that hammer
  the admin site, are failures. The cadence is deliberately slow and capped.
- **A fragile idle detector** that treats a brief lull between a member's two scans as
  "idle" and jumps in.

## Constraints

- **subScraper is one ~21k-line `main.py`.** New code follows its established shape:
  module-level config flags + lock, a `*_worker_loop()` daemon thread with a poll
  interval, `start_*_worker()` / `stop_*_worker()`, wired into the config-apply block
  (around `main.py:1723`, beside dynamic-mode/auto-backup/auto-cleanup).
- **Idle signal already exists:** `JOB_QUEUE` (`main.py:351`), `RUNNING_JOBS`
  (`:354`), `MAX_RUNNING_JOBS` (`:352`, **default 1**), all under `JOB_LOCK` (`:358`).
  Idle ≈ queue empty **and** no running jobs, observed stable across consecutive polls.
- **The pipeline is step-idempotent.** Each step checks a per-target `*_done` flag and
  marks itself *skipped* if already done (`main.py:8448`, and `:6991/:7146/:7177/:7207`);
  `resume_target_scan` refuses a target with no pending work (`:16180`). So a plain
  re-queue of a completed target runs a pipeline that skips everything and writes
  nothing. A real re-scan **must force** — clear the per-target step flags (and dedup)
  before enqueuing. This is the headline feature's core, not an afterthought.
- **Staleness source:** every completed job carries `completed_at` (persisted in
  `completed_jobs`/`recon.db`). **(Builder-check call, mine):** read staleness from
  `MAX(completed_at)` **per domain directly**, not from the state payload's
  `completed_at` around `main.py:16581` — that field is filled from the *first*
  completed-job row seen per domain and, with up to 10 jobs kept per domain
  (`MAX_COMPLETED_JOBS_PER_DOMAIN`, `:356`), can be an *older* completion than the
  latest, which would mis-rank staleness.
- **Enqueue entry point:** `start_pipeline_job(domain, wordlist, skip_nikto, interval)`
  (`main.py:16361`) creates and schedules a job; it inherits the queue-full ceiling
  (`MAX_QUEUED_JOBS`) and dedup (`:16375`). The forced re-scan clears flags, then calls
  this.
- **Single worker slot.** With `MAX_RUNNING_JOBS` default 1, an in-flight auto re-scan
  would make a later member job wait behind it. **Decision:** the watcher starts an auto
  re-scan **only when `MAX_RUNNING_JOBS > 1`**, so a member always has a free slot — no
  preemption machinery needed, and single-slot installs simply do no idle re-scans.
- **The brain lives on the admin site and is session-gated.** `app/brain/ask` and every
  other brain route go through `guardMutation` (Origin + admin session + session-bound
  CSRF + role) — `lib/auth.ts:40`, `lib/brain-routes.ts`. A headless box cannot call
  these. The bearer token to the brain backend (`COACH_BRAIN_TOKEN`) lives only inside
  `lib/server/brain.ts` and never leaves it.
- **Machine-auth precedent exists on the admin site:** `app/api/ledger/v1/intake`
  authenticates non-session service callers with three locks — a sender service
  certificate verified at the ingress (confined by `proxy.ts`), a per-sender bearer
  token compared with `crypto.timingSafeEqual` over sha256 hashes, and the domain's own
  rules; it is write-only, size-capped (`MAX_BYTES`), audited as `service:<sender>`, and
  reads no cookies. **The new brain endpoint copies this pattern.**
- **Privacy:** no member PII in brain inputs; target hostnames only, which the member
  themselves entered as in-scope.

## Approaches considered (the idle driver)

### A. One new idle-watcher daemon thread, reusing the existing queue — **chosen**

A single `idle_watcher_worker_loop()` daemon built like `dynamic_mode_worker_loop`
(`main.py:2566`). Each poll it checks idle state under `JOB_LOCK`; only after N
consecutive idle polls does it (a) if re-scan is enabled **and** a slot is spare,
force-re-scan the single stalest stale target; and (b) if enough wall-clock time has
passed and brain-suggest is enabled, make one call to the admin brain and store the
suggestion for the dashboard.

- **Trades:** one more daemon thread and new config. But it reuses every existing
  primitive (queue, lock, enqueue, config-apply wiring, worker lifecycle), so the
  surface area is small and familiar.
- **Why it fits:** re-scans go through the *same* `start_pipeline_job` path as member
  scans — one queue, one ordering — and the watcher re-confirms idle + a spare slot
  before enqueuing, so idle work provably cannot preempt member work.

### B. Hook the existing dynamic-mode worker — rejected

Folding this into the load-tuning loop overloads a worker whose job is tuning
`MAX_RUNNING_JOBS`, is gated on `PSUTIL_AVAILABLE`, and risks a blocking brain HTTP call
stalling capacity adjustments. Couples concerns that should fail independently.

### C. External cron / scheduled task — rejected

Can't see in-process idle state without a new status endpoint and a polling race, splits
the feature across two systems, and duplicates config and secret handling.

**Decision:** Approach A — lowest-risk, most idiomatic, and the only one where idle work
provably cannot preempt member work.

## How it gets built — decisions made

Defaults are tunable via `config` (a free-form key/value store, `save_config`
`main.py:3149` — no schema registration needed), read in the same apply block as the
other workers.

### subScraper (`main.py`)

- **New config flags** (defaults shown), applied near `main.py:1723`:
  - `idle_rescan_enabled` (default **off** — opt-in; changes tool behaviour)
  - `idle_rescan_freshness_days` (default **7**) — a target is "stale" past this age
  - `idle_watcher_poll_interval` (default **120** s)
  - `idle_confirm_polls` (default **3**) — consecutive idle polls before acting
  - `idle_rescan_max_per_hour` (default **2**)
  - `brain_suggest_enabled` (default **off**)
  - `brain_suggest_min_interval` (default **21600** s = 6 h)
  - `recon_brain_url` / env `RECON_BRAIN_URL` — the admin site's machine endpoint
  - env `RECON_BRAIN_TOKEN` — the per-sender bearer token (never in the config file)
- **Idle definition:** under `JOB_LOCK`, `len(JOB_QUEUE) == 0 and no running job`, held
  for `idle_confirm_polls` consecutive polls; any member job seen resets the counter to
  zero immediately. Re-scan also requires `MAX_RUNNING_JOBS > 1`.
- **Stalest-target pick:** from `MAX(completed_at)` per domain, choose the single oldest
  whose age ≥ `idle_rescan_freshness_days`; skip targets already in
  `RUNNING_JOBS`/`JOB_QUEUE`. One per idle entry; re-confirm idle before the next.
- **Forced re-scan with diff/notify:**
  1. Snapshot the target's current result state (subdomains, httpx/status, nuclei,
     takeover, cors — the fields already summarised in the state payload).
  2. Clear the target's per-step `*_done` flags (and dedup) so the pipeline actually
     re-runs; honour `idle_rescan_max_per_hour`.
  3. `start_pipeline_job(domain, wordlist=None, skip_nikto=…, interval=None)`.
  4. On completion, diff new vs. snapshot and record a concise change record
     (subdomains added/removed, status-code or title changes, new/changed takeover &
     nuclei/cors findings) attached to the target.
- **Dashboard surface:** a "Brain & idle activity" panel showing (a) the latest brain
  suggestion with its age and the targets it points at, with a dismiss control; and (b)
  recent auto-re-scan change records ("3 new subdomains on acme.com; takeover now
  flagged"). **Suggest-only** — no "run this" button that auto-enqueues in v1.
- **Lifecycle:** `start_idle_watcher_worker()` / `stop_idle_watcher_worker()` mirroring
  the dynamic-mode pair; daemon thread; started/stopped from the config-apply block.
- **Brain call helper:** `brain_suggest_call(summary)` POSTs JSON to `RECON_BRAIN_URL`
  with header `Authorization: Bearer <RECON_BRAIN_TOKEN>`, a bounded body (list of
  targets: name + age-days + a few flags, capped in count and string length), 35 s
  timeout. On any non-ok/error/timeout: log and skip this round (no retry storm). On
  success: store suggestion text + timestamp + referenced targets.

### Admin site (`labs-admin/the-xss-rat-laughing-potato`) — new machine brain endpoint

Modelled field-for-field on `app/api/ledger/v1/intake/route.ts`.

- **New route** `app/api/brain/v1/suggest/route.ts` (name TBD by builder):
  - Authenticates the caller via a new sender entry (e.g.
    `ADMIN_BRAIN_SUGGEST_TOKEN_RECON` → `"reconvault"`) using the same
    `timingSafeEqual`-over-sha256 bearer check; reads no cookies; relies on the ingress
    service-cert lock as the ledger route does (confirm `proxy.ts` confines the new path
    the same way).
  - Size-capped request body; audited as `service:reconvault` with lengths/counts only
    (never the question or answer text — matches the brain's existing audit discipline).
  - Calls the existing `askBrain(question, by)` from `lib/server/brain.ts` internally,
    with a `brainDeadline()` `by`, and returns a result word + the suggestion payload,
    nothing else. The brain prompt/route on the backend already frames answers as
    suggestions and treats input as data.
- **Role/scope:** this endpoint is suggestion-only; it must not expose any brain
  *mutation* capability. It is a read-style "ask" for an automated caller.

## What's left to the builder

- Exact dashboard panel markup/placement within the existing dashboard HTML (read-only
  card + dismiss control; follow surrounding style).
- Precise field list and caps for the brain `inputs` summary (keep it small; mirror the
  bounded-limits discipline the brain's routes use).
- The diff representation and where change records persist (reuse an existing
  `recon_data` persistence path if one fits).
- The admin endpoint's exact path, env var name, and `proxy.ts` ingress entry; the
  wording the endpoint sends as the brain question.
- Test specifics on both sides (`subScraper` unit/integration; admin site route test
  beside the ledger-intake tests; `cd` + the repo's own test command).

## Builder-check outcomes / calls made (please sanity-check while reading)

- **Staleness source:** switched to `MAX(completed_at)` per domain (my call; the state-
  payload field can be stale).
- **Re-scan is now a *forced* re-scan with a diff/notify step** (your choice: "force +
  diff & notify") — this is a real subsystem (flag-reset + snapshot + diff), reflected
  above, not just a call site.
- **Brain reach:** per your choice "route via admin brain", the design adds a new
  machine-auth endpoint on the admin site (grounded in the existing `ledger/v1/intake`
  pattern) and **drops `llm-gateway` from scope entirely**. If you'd rather Reconvault
  signed the gateway directly after all, that reverses this.
- **Preemption:** per your choice, idle re-scans run **only when `MAX_RUNNING_JOBS > 1`**
  — no preempt/pause hook; single-slot installs do no idle re-scans.

## Open decisions for Wesley (confirm before planning)

1. **Brain budget** — brain-suggest traffic rides the admin brain's existing coach-brain
   gateway budget. The 6 h cadence keeps that tiny; do you want a separate rate/spend
   limit for the `reconvault` sender, or is riding the existing budget fine?
2. **Default freshness window** — is 7 days a sensible default for "older target"?
3. **Brain cadence** — 6 h minimum between suggestions reasonable, or rarer?
