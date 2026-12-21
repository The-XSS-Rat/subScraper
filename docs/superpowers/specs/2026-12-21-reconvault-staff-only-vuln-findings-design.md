# Reconvault — staff-only vulnerability findings (nuclei + nikto)

**Date:** 2026-12-21
**Status:** draft — awaiting Wesley's approval
**Author:** Claude (brainstorming with Wesley)

## Intent / the why

Reconvault's dashboard is behind a login, but today **every logged-in user sees
everything**. Wesley is opening Reconvault to a wider, non-admin audience
(members) who should see the recon surface — subdomains, HTTP status, titles,
tech, screenshots, subdomain-takeover / CORS / JS-secret findings — but **must
not** see the output of the vulnerability scanners **nuclei** and **nikto**.
Those findings are actionable exploit information and stay staff-only.

"Staff" and "member" map onto the access model that already exists: a user row
has `is_admin`. **Staff = `is_admin` true. Member = any logged-in user with
`is_admin` false.** No new role system is introduced.

## Goals

- A non-admin logged-in user can use Reconvault normally but never receives
  nuclei or nikto data — not findings, not counts, not severities, not deltas,
  through **any** server door.
- An admin sees exactly what they see today (no behaviour change for staff).
- The gate is enforced **server-side**; the dashboard also hides the panels so a
  member isn't shown empty shells.

## Non-goals / anti-goals

- **Not** hiding takeover, CORS, or JS-secret findings — those stay visible to
  members (Wesley, 21 Dec 2026).
- **Not** building a new permissions/role framework — `is_admin` is enough.
- **Not** changing what admins see or how scans run. This is a visibility gate
  only; the pipeline still runs nuclei/nikto and stores results unchanged.
- **Not** a cryptographic/tenant-isolation guarantee — this is an
  authorization gate within one trusted deployment, not multi-tenant hardening.

## Constraints

- Single-file app (`main.py`, ~21k lines), stdlib `http.server`. Auth is
  session-based; helpers `_require_auth()` (any user) and `_require_admin()`
  (`is_admin`) already exist, and the dashboard JS already receives
  `data.user.is_admin` (`/api/auth/user`).
- `python` is not on PATH in this environment — tests run with bare `pytest`.
- Baseline suite has ~39 pre-existing unrelated failures; this change must add
  none and should ship with its own tests.
- This is unrelated to the open idle-rescan PR (#89). It lands on its **own
  branch off `main`**, in its own worktree, as its own PR.

## Approaches considered

- **A — one central predicate + strip at every emitter + lock the raw doors
  (chosen).** Add `viewer_can_see_vulns(user) -> bool` (= `is_admin`). Every
  place that emits per-subdomain data runs through a single
  `strip_vuln_findings(payload)` helper when the viewer is a member; the two
  doors that serve *raw* data where nuclei/nikto can't be cleanly filtered (the
  DB viewer and the raw `/results/` files) become admin-only; the dashboard
  hides the nuclei/nikto panels when `!is_admin`. One predicate, one strip
  helper, applied by a checklist of known emitters — easy to review for
  completeness.
- **B — ad-hoc stripping per route.** Rejected: no single place proves every
  door is covered; a new endpoint added later silently leaks.
- **C — a new member role / separate member dashboard.** Rejected: overkill;
  `is_admin` already expresses the two tiers, and a parallel view doubles the
  surface.
- **D — filter the DB viewer by column.** Rejected: nuclei/nikto live inside a
  per-subdomain JSON blob in the `subdomains` table, so column filtering can't
  remove them without parsing every blob. Locking the whole DB viewer to admin
  is simpler and leak-proof.

## The design (approach A)

### 1. One predicate, one strip helper
- `viewer_can_see_vulns(user)` → `bool(user and user.get("is_admin"))`.
- `strip_vuln_findings(obj)` → walks a state/target/subdomain payload and, for
  every subdomain entry, removes the `nuclei` and `nikto` keys (and any
  derived `nuclei_count` / `nikto_count` / severity fields the payload carries).
  Returns a cleaned deep-ish copy so the on-disk/in-memory state is untouched.

### 2. Server doors — strip for members (the completeness checklist)
Every emitter below must pass member output through `strip_vuln_findings`
(or its export-specific equivalent). This list is the acceptance surface:

| Door | Location (approx.) | Member behaviour |
|------|--------------------|------------------|
| `/api/state` | state builder ~17116, ~17179 | nuclei/nikto removed per subdomain |
| `/api/domain/<d>` | ~20516 | target's subdomains stripped |
| `/api/subdomain/<d>/<s>` | ~20549 | `sub_data` stripped |
| `/api/export/state` | `public_state` ~4193 / handler ~20866 | stripped before serialize |
| `/api/export/csv` | `build_targets_csv` ~ | `nuclei_findings`/`nikto_findings` columns dropped or zeroed |
| `/api/export/subdomains/csv` | `export_subdomains_csv` | same two columns dropped or zeroed |
| `/api/export/subdomains/txt` | `export_subdomains_txt` | already hostnames-only — no change |
| Static HTML report builder | ~8750–8850 | nuclei/nikto columns omitted for members |
| Agent API asset list | `/api/agent` ~19673, scope ~20160 | member session: `findings`/`severity_counts` nuclei/nikto zeroed or omitted |
| `recent_rescans` panel | `nuclei_delta` ~12201, state payload | `nuclei_delta` omitted/zeroed for members |

### 3. Raw doors — admin-only
- **DB viewer** (`/api/db/tables`, `/api/db/table/...`): change the gate from
  `_require_auth` to `_require_admin`. (Decision 1 below.)
- **Raw results** (`/results/`): `nuclei_*.json` and `nikto_*.json` require
  `is_admin`; `httpx_*.json` and `ffuf_*.json` stay available to members.

### 4. Client — hide the panels when `!is_admin`
The JS already knows `is_admin`. Hide, for members:
- Overview table nuclei/nikto columns + findings count (~12285, ~12432–12446).
- Subdomain detail "Nuclei Findings" / "Nikto Findings" sections (~13322–13390).
- The rescan-changes table's nuclei-delta cell (~12201–12208).
Client hiding is cosmetic; the server strip is the real gate (a member who
calls the API directly still gets nothing).

### 5. Scan-status badges — keep
The `nuclei: ✅/⏳` / `nikto: ✅/⏳` badges show only whether the scan *ran*, not
any finding. Default: leave them for members. (Decision 4 below.)

## Decisions for Wesley (answer any you disagree with; defaults in **bold**)

1. **DB viewer becomes admin-only** for everyone (not just vuln tables), because
   nuclei/nikto sit inside shared JSON blobs that can't be cleanly filtered.
   Members lose the raw DB viewer entirely. → **Yes, admin-only.**
2. **Hide nuclei/nikto completely from members — including counts, severities,
   and the rescan nuclei-delta**, not just full findings. (You said "see it",
   which I read as everything.) → **Yes, hide entirely.**
3. **Agent API**: a non-admin *session* also gets nuclei/nikto stripped from its
   asset output. → **Yes, strip for member sessions too.**
4. **Scan-status badges** (`nuclei_done`/`nikto_done`) stay visible to members
   (they reveal no findings). → **Keep.**

## What's left to the builder

- Exact field names and the smallest correct edit at each door.
- Whether the strip is a post-build pass in each handler or a flag threaded into
  the builders — builder's call, as long as the checklist is covered.
- Tests: one per server door proving a member response carries no nuclei/nikto
  and an admin response still does, plus the two admin-only doors returning 403
  for a member.
- Branch/worktree setup off `main` (via using-git-worktrees at execution time).

## Testing strategy

For each door in §2–3: a test with a seeded state containing nuclei + nikto
findings, asserting (a) admin request still includes them, (b) member request
does not (and admin-only doors 403 for a member). Full suite stays green bar the
known pre-existing failures.
