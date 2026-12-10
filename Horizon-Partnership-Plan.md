# Keystone + Horizon (+ Scaena) Partnership Plan

Dec 9, 2026 · Kris · Status: PLAN, decisions confirmed (no code yet)

## Summary

Keystone becomes the one place people sign in and the source of truth for who
belongs to which cohort. Horizon becomes a Keystone client app: it stops
running its own login and keeps everything about courses, the task board,
progress and review. Scaena joins as a second Keystone client, where students
do hands-on course work (starting with course-1, *Agentic Software
Engineering*), and it reports progress back to Horizon and puts incident and
follow-up cards on the team's Horizon board.

Neither app is in production, so we start fresh (no data migration) and
delete duplicate code instead of keeping it behind flags for long.

TaskFolio stays inside Horizon (`internal/tasking`). Keystone's earlier plan to
make TaskFolio its first client (`SPEC.md`, "TaskFolio migration") is replaced
by this plan: Horizon is the first client.

```
          ┌──────────────────────────── Keystone · id.zipcode.rocks ────────────────────────────┐
          │ people · passwords · GitHub sign-in · invites · public sign-up · orgs · cohorts      │
          │ roles (student, ta, instructor) · app access · OIDC · directory API · service tokens │
          └──────────────┬─────────────────────────────────────────────┬────────────────────────┘
               sign-in + │ cohorts claim, directory sync      sign-in + │ cohorts claim
                         ▼                                             ▼
   ┌──────────── Horizon · learn.twinarrows.ai ──────────┐  launch  ┌──── Scaena · stage.twinarrows.ai ────┐
   │ courses · weekly modules · content · schedules       │ ───────► │ team stacks of laurelposts.com       │
   │ personal and team boards (students' main tracker)    │          │ drills, incidents, debriefs          │
   │ submissions · review · progress · entitlements       │ ◄─────── │                                      │
   └──────────────────────────────────────────────────────┘ activity └──────────────────────────────────────┘
                                                            events,
                                                       incident cards
```

## Who owns what

| Concern | Owner | Notes |
| --- | --- | --- |
| Person identity, email, password, GitHub account | Keystone | Apps key people by Keystone `sub`, never by email |
| Sign-in (password or GitHub), password reset, invites, public sign-up | Keystone | Horizon's GitHub OAuth, roster whitelist, invites and reset flows are removed |
| Orgs, cohorts, cohort membership and cohort role | Keystone | Bulk CSV roster upload lives here |
| Which apps a person may open | Keystone | Per-app grants to cohorts and people |
| Courses, weekly modules, content items, offerings, schedules | Horizon | Horizon cohorts link to Keystone cohorts by key |
| Personal and team boards, assignments, submissions, review, progress | Horizon | The student's main tracker for a course |
| Course entitlements, purchases, self-paced offerings | Horizon | Keyed to the Keystone-backed user |
| What a person may do inside a course | Horizon | From Keystone roles plus Horizon entitlements |
| Team stacks, fault injection, drills, scoring, debriefs, competencies | Scaena | Sends status, evidence links and cards to Horizon |
| Slack, Discord, Zoom links per cohort or offering | Horizon | Not identity data |

## Decisions (confirmed Dec 9, 2026)

| # | Question | Decision |
| --- | --- | --- |
| D1 | How students sign in | Keystone adds **Sign in with GitHub** for accounts with a connected GitHub. Invited students can finish setup with GitHub and skip the password. Email and password stay for staff, public learners and as a fallback. |
| D2 | Where the roster lives | **Keystone.** Horizon's `cohort_roster` whitelist and GitHub-handle upload are retired. Instructors upload the CSV in Keystone. |
| D3 | Cohort roles | Keystone cohort roles become **`student`, `ta`, `instructor`** (today's `admin` is renamed `instructor`). Org admins stay as lead instructors. `super_admin` maps to Horizon `admin`. |
| D4 | Instructor reach in Horizon | **Global for now:** account role = highest cohort role; instructors see every cohort, as today. Scoping is a later option, outside this plan. |
| D5 | How Horizon learns about people before they sign in | A Keystone **directory API**, so Horizon can assign tasks to a whole cohort before anyone has signed in. |
| D6 | Public learners (Horizon "local students") | Accounts move to Keystone (**public sign-up**, off by default, enabled per org). Public learners join the org with slug **`public-learners`**. Entitlements, purchases and self-paced offerings stay in Horizon. |
| D7 | Break-glass access if Keystone is down | One Horizon local admin login at a separate path, **off by default**, enabled by `HORIZON_BREAK_GLASS=on`. |
| D8 | Board statuses | **Keep the four statuses** (`pending`, `in_progress`, `completed`, `blocked`). Review state stays a badge driven by submissions (Epoch 3, I-12). Incident and follow-up are card *types*, not columns. |
| D9 | Scaena results in Horizon | Horizon shows **status plus a link** to Scaena's debrief or portfolio item. Competency levels stay in Scaena, consistent with Horizon's no-grades philosophy. |
| D10 | Hosts | Defaults: Keystone `https://id.zipcode.rocks`, Horizon `https://learn.twinarrows.ai`, Scaena `https://stage.twinarrows.ai`. Every app reads its own public URL and its partners' URLs from env vars (below), so any host can change without code changes. One Caddy in front, apps on a shared Docker network with no published ports. |
| D11 | Team board for Scaena courses (course-1 C1-4, C1-10) | **Horizon team boards.** Each course-1 team gets a shared board in Horizon. Scaena creates incident and follow-up cards through Horizon's API. Students track everything in one place. |
| D12 | TA permissions | **TAs can review** submissions (accept or request revision); instructors can override. |
| D13 | Membership freshness | **Within about 5 minutes:** Horizon polls Keystone's change feed, updates on every sign-in, and has a "Sync now" button for admins. No webhooks for now. |

### Host configuration (D10)

| App | Its own URL | Partner URLs |
| --- | --- | --- |
| Keystone | `KEYSTONE_ISSUER` (default `https://id.zipcode.rocks`) | Client redirect and post-sign-out URLs are registered per app in Keystone, not configured by env |
| Horizon | `HORIZON_BASE_URL` (default `https://learn.twinarrows.ai`) | `HORIZON_KEYSTONE_ISSUER` (default `https://id.zipcode.rocks`), `HORIZON_SCAENA_URL` (default `https://stage.twinarrows.ai`) |
| Scaena | `SCAENA_BASE_URL` (default `https://stage.twinarrows.ai`) | `SCAENA_KEYSTONE_ISSUER` (default `https://id.zipcode.rocks`), `SCAENA_HORIZON_URL` (default `https://learn.twinarrows.ai`) |

Local development overrides all of these to `http://localhost:<port>` (Keystone
9210). Keystone's default issuer is already `https://id.zipcode.rocks`.
Cross-domain sign-in (zipcode.rocks to twinarrows.ai) works because OIDC uses
redirects, not shared cookies.

## The contract between Keystone and its apps

Versioned, and written into Keystone's README so Horizon, Scaena (and later
Athena) build against the same thing.

- **Person key:** `(iss, sub)`. `sub` is Keystone's user id as a string.
- **Scopes:** `openid profile email cohorts`, plus `offline_access` only if an app needs refresh tokens.
- **`cohorts` claim:** `[{org, cohort, name, role, archived}]` with `role` in `student | ta | instructor`. Plus `orgs` (lead instructor of) and `super_admin`.
- **Cohort key:** `org/cohort` slugs. Slugs are fixed once a cohort has members.
- **Directory API** (service-to-service): lists cohorts and members with `sub`, name, email, GitHub login and role, and a change feed.
- **Service tokens:** apps call each other with Keystone `client_credentials` tokens that carry an audience and scopes; the receiving app checks them with `/introspect`. Scopes: `directory.read` (Horizon), `horizon.activity.write` and `horizon.board.write` (Scaena).
- **Sign-out:** apps clear their own session and send the browser to Keystone's sign-out endpoint, which returns to a registered URL.

## What course-1 needs from this plan

From `scaena/docs/course-requirements.md` and `scaena/textbook/course-1/`:

- **Shape:** 16 weeks, one textbook chapter per week (chapters 1–16), so a Horizon course with 16 weekly modules. Each week has a lecture day, a drill or practice day, a debrief day and a weekend lab whose output goes into the student's portfolio.
- **Teams:** each team shares one long-lived copy of laurelposts.com for the whole course (C1-2), with a team repo and pipeline (C1-3). Teams map to Horizon tasking groups.
- **Board from week 1** (C1-4): planned tickets, incident cards and follow-up cards on a team board. Its stated fallback is "TaskFolio or a plain board", which is what Horizon's board now is.
- **Incident cards from alerts by week 10** (C1-10): an alert webhook creates an incident card that shows symptoms only, its source, links to dashboards and queries for the time window, and the change events in that window. Postmortems must create at least one follow-up card with an owner.
- **Portfolio evidence** (weekend labs, postmortems, transcripts) is linked from cards and feeds the credentials in week 16 (C1-14).

Week 1 of the first course-1 cohort therefore needs Phases 2, 4a, 4b and 4g.
Week 10 needs Phase 5's card API with a working Scaena alert path.

## Phases

Phases 1 and 4 can run in parallel: the board work does not depend on the
sign-in change. Everything else is in order.

```
Phase 0 ──► Phase 1 (Keystone) ──► Phase 2 (Horizon on Keystone) ──► Phase 3 (Horizon cleanup) ──┐
                                         └──► Phase 2A (test GitHub identities)                    │
   │                                                                                               ├──► Phase 5 (Horizon ↔ Scaena API) ──► Phase 6 (Scaena on Keystone)
   └──────► Phase 4 (boards, Horizon) ─────────────────────────────────────────────────────────────┘
```

### Phase 0 · Contract and quick hardening

Both repos. Small.

- Record the contract above in Keystone's README and link this file from both READMEs.
- Host defaults and env overrides (D10) in both apps: Horizon's `HORIZON_BASE_URL` default becomes `https://learn.twinarrows.ai`; add `HORIZON_KEYSTONE_ISSUER` and `HORIZON_SCAENA_URL`. Update `PROD.md`.
- Horizon security fixes that are needed regardless of Keystone:
  - **CSRF tokens** on every state-changing form and HTMX request (today Horizon relies on `SameSite=Lax` only).
  - **Hash session tokens** at rest (`sessions.id` is the raw cookie value today).
  - Stop trusting `X-Forwarded-For` in `auth.ClientIP` unless the request comes from the configured proxy.
- Keystone: mark the TaskFolio section of `SPEC.md` as superseded by this plan.

**Done when:** the contract is published; the three Horizon fixes are merged with regression tests.

### Phase 1 · Keystone: ready to be everyone's sign-in

Keystone repo. Ordered by what Horizon needs first.

1. **Cohort roles `student`, `ta`, `instructor`** (D3). Migration renames `admin` to `instructor`; CSV import, roster pages and the `cohorts` claim accept all three. Checks that mean "cohort admin" treat `instructor` the same; `ta` sees the roster read-only.
2. **Directory API** (D5) for confidential clients granted `directory.read`:
   - `GET /api/v1/cohorts` (key, name, archived, org)
   - `GET /api/v1/cohorts/{org}/{cohort}/members` (sub, name, email, github, role, status)
   - `GET /api/v1/changes?after=<cursor>`: membership, role, status and profile changes, built from the existing audit log.
3. **Per-client scopes and audiences.** A super admin chooses which API scopes each client may request. `client_credentials` tokens carry `aud` and `scope`; `/introspect` returns them.
4. **Sign in with GitHub** (D1) for accounts with a connected GitHub; invite acceptance offers "Continue with GitHub" so a password is optional (`users.password_hash` becomes nullable; password sign-in is refused for accounts without one).
5. **Sign-out endpoint** (`end_session_endpoint` in discovery) with registered post-sign-out URLs per client.
6. **Public sign-up** (D6), off by default, enabled per org: email, name, password or GitHub, email verification, then a return to the app that sent the person. New accounts join the `public-learners` org. App access for these people comes from a grant to that org.
7. **Dev seed file** (`KEYSTONE_SEED_FILE`): JSON with orgs, cohorts, people and clients (fixed client IDs and dev secrets), loaded only into an empty database, so Horizon and Scaena can run against a real local Keystone in one `docker compose up`.

**Done when:** each item has handler tests (normal and HTMX forms where there is UI, invalid input, and the directory API's auth failures); the README documents the API; a seeded local Keystone issues tokens with the new roles.

### Phase 2 · Horizon signs in through Keystone

Horizon repo. Behind `HORIZON_AUTH=keystone` until Phase 3 removes the old path.

1. **OIDC client** (confidential, authorization code + PKCE, `state` and `nonce`), using discovery from `HORIZON_KEYSTONE_ISSUER`. Validate ID tokens (RS256, issuer, audience, expiry, nonce). Keep Horizon's own server-side session after sign-in.
2. **Person mapping:** `users.keystone_sub TEXT UNIQUE`. Sign-in finds the user by `sub`, creating them if new, and refreshes name, email and GitHub login from the claims. Email is never used to match accounts.
3. **Cohort mapping:** `cohorts.keystone_key TEXT UNIQUE` (`org/cohort`). Horizon cohorts keep their dates, channels and offerings.
4. **Membership sync** (D13): on every sign-in from the `cohorts` claim, and in the background by polling the directory change feed about every 5 minutes, plus a "Sync now" button for admins. Sync creates user rows for members who have not signed in yet.
5. **Role mapping:** cohort role → `cohort_members.role`; account role = highest cohort role (`instructor` beats `ta` beats `student`; D4); `super_admin` → `admin`. TAs get the review queue (D12).
6. **Sign-out** clears the Horizon session, then redirects to Keystone's sign-out endpoint.
7. **Break-glass admin** (D7): local password sign-in at a separate path, only when `HORIZON_BREAK_GLASS=on`.
8. **Admin UI:** roster pages become read-only views of the synced membership, with a link to manage the cohort in Keystone. Creating a Horizon cohort asks which Keystone cohort it links to.
9. **Local dev:** a compose file runs Keystone (seeded) and Horizon together.

**Done when:** a seeded student, TA, instructor and super admin can each sign in through Keystone and see the right pages; a cohort-wide task assignment reaches members who have never signed in; removing someone from a cohort in Keystone removes their Horizon membership within about 5 minutes; tests cover the callback's failure cases (bad state, bad nonce, wrong audience, expired token, user without app access).

### Phase 2A · Test GitHub identities

Mostly Keystone. Requested Dec 10, 2026 for testing running deployments with mock cohorts.

Keystone lets people into apps only after they connect GitHub, so fake students with
made-up emails can't reach Horizon. Phase 2A adds an opt-in namespace of test GitHub
identities that count as connected:

- `KEYSTONE_FAKE_GH=on` turns it on (off by default). `KEYSTONE_FAKE_GH_PATTERN=twaifake`
  is a prefix: test identities are the prefix plus digits (`twaifake1`, `twaifake2`).
- Stored with a negative `github_id` (`-1`, `-2`), so they can never collide with real
  GitHub accounts. Test people sign in with a password, never with GitHub.
- Turning the flag off makes test identities count as not connected again (a kill
  switch); the data stays. Only super admins assign them, and every change is audited.
- Apps learn about them through an additive `github_test: true` claim and directory
  field, and must not call GitHub for those logins. Horizon needs no flag of its own:
  in Keystone mode it doesn't call GitHub with people's logins.

| Item | Repo | Issue |
| --- | --- | --- |
| 1. Config, access rule and kill switch | Keystone | #45 |
| 2. Assign or remove test identities on the person page | Keystone | #46 |
| 3. CSV import (`github`, `password` columns) and seed support | Keystone | #47 |
| 4. `github_test` claim and directory field | Keystone | #48 |
| 5. Show test people; mock-cohort testing docs | Horizon | ZipCodeCore/horizon#266 |

**Done when:** with the flag on, a super admin imports a CSV of mock students with
`github=auto` and initial passwords; those people sign in to Horizon through Keystone
and appear with a "test" badge; with the flag off, they are refused with "Connect your
GitHub account…".

### Phase 3 · Horizon removes its duplicate identity code

Horizon repo. Fresh start, so this is deletion plus migrations.

- Remove GitHub OAuth (`internal/auth/oauth_github.go`), `cohort_roster`, the handle-upload UI, invites, email verification and password reset (`internal/localstudent` sign-up, invite and reset handlers), and `auth_credentials` except the break-glass admin.
- Public course pages (`/learn`) and the "start" or "buy" intents send new learners to Keystone sign-up with a return URL, then resume the intent after sign-in (today's `AfterLogin` hook).
- Entitlements, access requests, purchases and self-paced cohorts stay; they key on the Keystone-backed user.
- Remove the `HORIZON_AUTH` flag.
- Update `PROD.md`, `README.md`, `docs/auth-and-cohort-access-spec.md` (mark superseded) and `docs/tasking.md`.

**Done when:** Horizon has no password, GitHub OAuth or invite code outside the break-glass path; all tests pass; the public sign-up → buy or start → course flow works end to end against a local Keystone.

### Phase 4 · Make the board the student's main tracker for a course

Horizon repo. Can start right after Phase 0. Builds on what Epoch 3 already
shipped: course and content links on tasks, status history and the as-of
scrubber, acknowledge, submissions with the review gate, threads, schedule
batches and the progress dashboard.

**4a · Course-scoped board**
- A course switcher on `/tasking` (`?course=`), defaulting to the student's current offering; "All courses" stays available.
- Optional swimlanes by module (week, for course-1).
- Course and offering pages link to "Your board for this course".

**4b · Course items become cards automatically**
- When a module unlocks for an offering (using `unlock_offset_days` and `module_unlock_overrides`), its required labs, projects, readings, exercises and quizzes become cards for each student, linked by `content_item_id` and `course_id`.
- Uses the existing pending-batch publish step, so instructors can review before cards appear; a per-offering setting can auto-publish.
- Idempotent: at most one live card per student and content item (unique index on `owner_id, content_item_id` where not deleted).
- New column `tasking_tasks.source` (`student`, `instructor`, `course`, `external`) so the board shows where a card came from and students cannot delete generated cards.

**4c · Card status follows the work**
- Marking content complete, passing a quiz, or having a lab or project submission accepted moves the linked card to `completed`; a revision request moves it back to `in_progress`.
- The review state (submitted, in review, revision requested, accepted) shows on the card as a badge (D8). TAs and instructors review (D12).
- Moving a card does not mark content complete on its own, except for self-reported types (reading, discussion), which work both ways.

**4d · Richer cards**
- A checklist per card. Project cards start with the project's acceptance criteria as checklist items.
- Links on the card: starter repo, the content item, the resource URL, portfolio evidence, and later "Open in Scaena".
- Due soon and overdue states, and thread and checklist counts on the card face.

**4e · Blocked means "I need help"**
- Moving a card to `blocked` asks what is blocking the student, posts it to the card's thread, and notifies the course's instructors and TAs (and the Slack relay when that is on).
- Blocked cards appear in an instructor "Needs help" queue with links to office hours.

**4f · Instructor course board**
- Per offering: students (alphabetical, never ranked) by column counts, with filters for blocked, overdue and stale (`in_progress` longer than N days, from status history), and by team.
- Drill-down reuses the existing read-only student board.

**4g · Team boards** (D11)
- A **team** is a tasking group with a team board. Team cards carry `group_id`, may be unassigned (`owner_id` becomes nullable for team cards) or assigned to one teammate, and appear both on the team board and on the assignee's personal board for that course.
- New card types for team work: `ticket`, `incident` and `follow-up` (added to `task_type`). Incident cards carry a severity (SEV1–SEV4), a source (alert, customer, teammate) and links (dashboards, queries, change events). Follow-up cards link back to the incident or postmortem that created them.
- Any team member can create tickets and follow-ups and drag team cards; instructors and TAs can do everything a member can.
- The instructor course board (4f) gains a per-team view.

**Done when** (per sub-phase): handler tests for normal and HTMX requests, migrations tested on a fresh database, and the flow exercised in a browser for a student and an instructor (and for 4g, two teammates).

### Phase 5 · Horizon ↔ Scaena API

Horizon and Keystone. Build Horizon's side before Scaena is ready, using a small
fake Scaena for tests.

- **External activities in Horizon:** a content item kind `external` with `provider` (`scaena`), `activity_key` (for example `course-1/w12-drill`) and a launch URL built from `HORIZON_SCAENA_URL`. Course import (`internal/courseimport` and the `external_key` columns) creates the 16 weekly modules, chapter readings and Scaena activities from a course manifest.
- **Launch:** the card's "Open in Scaena" link opens `<SCAENA_URL>/launch?activity=<key>&task=<id>`. No secrets in the URL. Scaena signs the person in through Keystone (no prompt if they are already signed in) and checks the activity with Horizon's API.
- **Horizon API for Scaena**, authenticated with Keystone service tokens and checked with `/introspect`:
  - `GET /api/v1/people/{sub}/activities/{key}`: is this person assigned this activity, in which offering and team, and is it unlocked.
  - `POST /api/v1/activity-events` (scope `horizon.activity.write`): `{sub, activity_key, event, occurred_at, idempotency_key, evidence_url, summary}` with `event` in `started | submitted | completed | needs_revision`.
  - `POST /api/v1/teams/{team}/cards` and `PATCH /api/v1/cards/{id}` (scope `horizon.board.write`): create and update team cards. This is how alert webhooks become incident cards (C1-10) and postmortems become follow-up cards.
- **Event mapping:** `started` → card `in_progress`; `submitted` → a submission in the review queue; `completed` → card `completed` and content progress complete; `needs_revision` → card back to `in_progress` with the summary posted to the thread. Events and card writes are stored with their idempotency keys; repeats are ignored.
- **Status, not scores** (D9): Horizon stores Scaena's status and evidence or debrief link; competency levels stay in Scaena.
- **Keystone:** register the `horizon.activity.write` and `horizon.board.write` scopes and grant them only to Scaena's client.

**Done when:** a fake Scaena client can launch, report each event type, create an incident card on a team board and a follow-up card linked to it, and the boards update; tests cover bad tokens, wrong scope, unknown activity or team, a person not assigned the activity, and duplicate events.

### Phase 6 · Scaena joins as a Keystone client

Scaena repo, during its prototype (Scaena roadmap phase 2).

- Register Scaena in Keystone (confidential client, redirect `https://stage.twinarrows.ai/...`), grant it to the cohorts taking course-1, and request `openid profile email cohorts`.
- Use the `cohorts` claim for cohort membership and Horizon's activity API for team membership; no Scaena-local accounts.
- Implement the launch route, activity events, and alert-to-incident-card and postmortem-to-follow-up calls (Phase 5).
- Publish the course-1 manifest (16 weekly modules, chapter readings, labs, drills, activity keys) for Horizon's importer.
- Scaena keeps its own run data, scoring and debriefs; Horizon links to them (D9).

**Done when:** a student sees a week's lab card in Horizon, opens it in Scaena without signing in again, completes it, and the card moves to completed or into review; an injected fault's alert puts an incident card on the team's board.

## Cross-cutting

- **Testing across apps:** each repo keeps its own unit and handler tests. A shared local stack (Keystone seeded with Horizon's and Scaena's clients) supports one end-to-end check per phase.
- **Deployment (D10):** Caddy serves `id.zipcode.rocks`, `learn.twinarrows.ai` and `stage.twinarrows.ai`; the apps share a Docker network and publish no ports. Callback and post-sign-out URLs are registered exactly in Keystone, with separate clients for local development.
- **Athena:** if the quiz and exam platform from Horizon's Epoch 3 (I-16) goes ahead, it follows Scaena's pattern: a Keystone client that reports activity events to Horizon.
- **Workflow:** each phase item becomes a GitHub issue in the repo that does the work, following each repo's `AGENTS.md`; this file holds the cross-repo decisions.

## Still open

- Whether `public-learners` members also belong to a cohort (for example one self-paced cohort per course), or only to the org (D6).
- Course-1 team size and how teams are formed (instructor-assigned in Horizon, or imported with the roster CSV in Keystone).
- The course-1 manifest format: owned by Scaena, agreed with Horizon's importer in Phase 5.
