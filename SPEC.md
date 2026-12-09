# Keystone Spec: App Access and Admin UX

Dec 8, 2026 · Kris

## Summary

Keystone is the one sign-in and access list for the apps in Kris's portfolio: it says who a person is and which apps they may open. TaskFolio (tasking.zipcode.rocks) is the first app. It moves to Keystone once the access model and admin interface in this spec are built.

> **Superseded in part (Dec 9, 2026).** TaskFolio now lives inside Horizon (`internal/tasking`), and **Horizon is Keystone's first client app**, followed by Scaena. The "TaskFolio migration" section and phase 6 of the build order below no longer apply; see [Horizon-Partnership-Plan.md](Horizon-Partnership-Plan.md). Cohort roles are now `student`, `ta` and `instructor` (this spec's cohort "admin" is the instructor). Where this spec says TaskFolio as an example app, read Horizon.

Keystone already works as an OpenID Connect provider with organizations, cohorts, members and registered apps. What it lacks is any control over who may use which app: today every account can sign in to every app. The admin screens are also too thin to run a real cohort. They have no edit, no disable, no search, no password reset and no bulk import.

| Topic | Decision |
| --- | --- |
| Branding | Neutral, with no CodeHavn references. Organizations are whatever groups Kris needs (ZCW programs, TwinArrows courses). |
| App access | Granted per app, to whole cohorts and to individual people. Keystone has no app-specific roles. Super admins open every app. Org-wide grants may come later. |
| Instructor levels | Cohort admins run one cohort. Org admins (lead instructors) count as admins of every cohort in their org. Apps receive both in the token. |
| Who uses admin screens | A small group of super admins. Instructors and students see only their own account pages, plus a read-only roster for instructors. |
| Sign-in | Email address and password. Students use whatever email they gave at enrollment. |
| Email | Keystone runs at id.zipcode.rocks and sends mail through MXroute (SMTP) as noreply@zipcode.rocks. |
| Onboarding | Bulk CSV roster upload. Each new person gets an emailed invite to set their own password. |
| Profile | A GitHub account is required, verified by connecting it through GitHub on first sign-in. |
| Archived cohorts | Members keep their app access as alumni. Archiving hides the cohort from default lists and marks it archived in tokens. |
| Sessions and passwords | A sign-in lasts 7 days. Passwords need at least 8 characters. |

## Concepts and data model

The model keeps today's orgs, cohorts and members and adds four things: app access grants, org admins, account status and an audit trail. In the interface, "Clients" becomes "Apps". The OAuth word "client" stays in code and in the setup details.

| Concept | What it is | Change from today |
| --- | --- | --- |
| Person | A user account, identified by email | Adds verified GitHub account, status (invited, active, disabled) and last sign-in |
| Organization | A group of cohorts, such as a program or a brand | Adds org admins |
| Cohort | One course offering, with members | Adds archived state |
| Membership | A person in a cohort as student or admin | Unchanged |
| Org admin | A lead instructor, admin of every cohort in the org | New |
| App | A registered OAuth client (TaskFolio, later others) | Adds home URL, description, disabled state; becomes editable |
| Access grant | Permission for a cohort or one person to sign in to an app | New |
| Email token | A single-use link for an invite or password reset | New |
| Audit event | A record of who changed what, and when | New |

Schema changes (SQLite):

- `users`: add `github` (unique, case-insensitive, empty until the profile is complete), `github_id` (GitHub's numeric user ID, which stays the same if the handle is renamed), `status` (`invited`, `active`, `disabled`), `email_verified_at`, `last_login_at`. `password_hash` stays empty until an invite is accepted.
- `org_admins (org_id, user_id)`: new.
- `cohorts`: add `archived_at`.
- `clients`: add `home_url`, `description`, `disabled_at`.
- `app_grants (client_id, subject_type, subject_id)`: new. `subject_type` is `cohort` or `user`; an `org` type can be added later.
- `email_tokens (token_hash, user_id, purpose, expires_at, used_at)`: new. `purpose` is `invite` or `reset`.
- `email_outbox (id, to_addr, template, status, error, created_at, sent_at)`: new, so failed sends are visible and can be resent.
- `audit_log (id, at, actor_user_id, action, target_type, target_id, detail)`: new.

The schema is created today with `CREATE TABLE IF NOT EXISTS`. These changes need a small numbered-migrations step that runs at startup and records the schema version, so existing databases upgrade in place.

## Access rule

After a person signs in, `/authorize` checks whether they may enter the requesting app. Today that check is missing. The rules run in order, and the first one that matches decides:

1. The person is disabled: refuse. Sign-in itself already fails.
2. The app is disabled: refuse.
3. The person's profile is incomplete (no connected GitHub account): send them to the profile step first, then continue.
4. The person is a super admin: allow.
5. The app has a grant to this person directly: allow.
6. The app has a grant to a cohort the person belongs to, in any role, including archived cohorts, so alumni keep access: allow.
7. Otherwise refuse, with a Keystone page that reads "You don't have access to TaskFolio. Ask your instructor if you think this is a mistake." It has a "Back to TaskFolio" link that returns `error=access_denied` to the app.

The same check runs again on every refresh-token exchange and on `/introspect`. Someone removed from a cohort therefore loses an app within one access-token lifetime, without having to sign out. The check result and the reason ("via cohort Java 2026") are recorded in the audit log only for refusals, to keep the log small.

## What apps receive

Apps get identity and group facts in the ID token and from `/userinfo`. They decide for themselves what each role may do inside the app. Apps key their own records on `sub`, which never changes, and never on email, which can.

| Scope | Claims | Change |
| --- | --- | --- |
| `openid` | `sub` | None |
| `profile` | `name`, `preferred_username`, `github` | Adds `github` |
| `email` | `email`, `email_verified` | `email_verified` becomes real once invites verify the address |
| `cohorts` | `cohorts`, `orgs`, `super_admin` | Adds `orgs`; marks archived cohorts with `"archived": true` |
| `offline_access` | refresh token | None |

Example for a lead instructor who also teaches one cohort directly:

```json
{
  "sub": "42",
  "name": "Ada Lovelace",
  "email": "ada@example.com",
  "github": "adalovelace",
  "cohorts": [
    {"org": "zcw", "cohort": "java-2027-1", "name": "Java 2027.1", "role": "admin"}
  ],
  "orgs": [
    {"org": "zcw", "name": "Zip Code Wilmington", "role": "admin"}
  ],
  "super_admin": false
}
```

How TaskFolio reads this at each sign-in:

- Super admin, or `orgs[].role = admin`: instructor who sees every cohort in that org.
- `cohorts[].role = admin`: instructor who sees only those cohorts.
- `cohorts[].role = student`: student in those cohorts.

TaskFolio refreshes these roles at every sign-in and keeps no role of its own. A cohort marked archived means the person is an alumnus, so TaskFolio can show their work read-only.

## Account lifecycle

Every account starts as an emailed invite, and people set their own passwords. Admins never type or see a student's password, except as a one-time fallback when email fails.

| Status | Meaning | Can sign in |
| --- | --- | --- |
| Invited | Account exists; invite not yet accepted | No |
| Active | Password set and email verified | Yes |
| Disabled | Turned off by a super admin; memberships kept | No |

### Email through MXroute

- Keystone sends over SMTP using `KEYSTONE_SMTP_HOST`, `KEYSTONE_SMTP_PORT` (465 or 587), `KEYSTONE_SMTP_USER`, `KEYSTONE_SMTP_PASSWORD` and `KEYSTONE_MAIL_FROM` (for example `Keystone <noreply@zipcode.rocks>`).
- The sending domain needs SPF, DKIM and DMARC records set up in MXroute, or invites land in spam.
- Every message goes through the outbox table first. A failed send shows on the person's page with a Resend button, instead of failing silently.
- Messages are plain text with a simple HTML version: invite, password reset, and password-changed notice.

### Flows

1. **Invite.** An admin adds a person, one at a time or by CSV. Keystone creates an Invited account and emails a link valid for 7 days. Opening it shows a Set password page. Setting a password activates the account and marks the email verified.
2. **Expired invite.** The link page says it has expired and offers "Email me a new link". Admins can also resend from the person's page or in bulk from a cohort.
3. **First sign-in profile.** Before anyone reaches an app, Keystone asks them to complete their profile: name (prefilled) and a required Connect GitHub button. It sends the person through GitHub's own sign-in, and Keystone records the handle and GitHub's numeric user ID that come back. Keystone asks GitHub only for the public profile, with no repository permissions. One GitHub account can belong to only one Keystone person. Existing accounts see this step at their next sign-in. Keystone reuses TaskFolio's existing GitHub OAuth app, configured with `KEYSTONE_GITHUB_CLIENT_ID` and `KEYSTONE_GITHUB_CLIENT_SECRET`. In GitHub's settings, its callback URL changes to `https://id.zipcode.rocks/github/callback`, and the app is renamed (for example "Zipcode Sign-in"), because students see that name on GitHub's authorize screen. GitHub OAuth apps allow only one callback host, so local development needs a second OAuth app with a localhost callback.
4. **Forgot password.** A link on the sign-in page asks for an email. The response is the same whether or not the account exists. The reset link is single-use and valid for 1 hour. Using it ends all sessions and refresh tokens, as password changes already do.
5. **Admin reset.** From a person's page: "Send reset email". If email is failing, "Set temporary password" shows a generated password once and forces a change at the next sign-in.
6. **Disable and enable.** Disabling ends sessions, revokes tokens and blocks sign-in, but keeps memberships and history. Enabling restores everything. Accounts that have never signed in can be deleted outright; others can only be disabled.
7. **Email change.** Super admins can edit an email. Keystone sends a verification link to the new address and keeps the old address until it is confirmed.

Because sign-in and password reset are public pages, both need rate limiting per IP address and per account. The README lists this as not yet supported. A sign-in session lasts 7 days (12 hours today), and passwords need at least 8 characters.

## Admin interface

The admin screens are organized around three questions: who is this person and what can they reach, who is in this cohort, and who can use this app. Today the pages follow the database tables instead. Only super admins see these screens.

### Conventions on every page

- **Navigation:** People · Cohorts · Apps · Organizations · Activity · Settings. A search box in the header finds a person by name, email or GitHub handle.
- **Lists are tables.** Each has search, filters, sortable columns, a count and an empty state that says what to do next.
- **Everything can be edited.** Every entity has a detail page with edit and disable. Nothing in the admin screens is create-only.
- **Consequences are stated.** Confirmations name the effect, such as "Remove 3 people from Java 2027.1? They lose access to TaskFolio." They never just say "Are you sure?".
- **Access is explained.** Wherever access appears, the reason appears next to it: "via cohort Java 2027.1", "direct", "super admin".
- **Same build approach.** Server-rendered HTML with HTMX, and every form works without JavaScript, as AGENTS.md requires. Each action shows a flash message, and HTMX updates the table row in place.

### People

- **List:** name, email, GitHub, cohorts, status, last sign-in. Filters: status, org, cohort, app access, profile incomplete, never signed in. Buttons: Add person, Import CSV.
- **Person page:**
  - Header: name, email, GitHub link and status badge.
  - Cohorts: each with its role, plus "Add to cohort".
  - Org admin of: each org, plus add and remove.
  - Apps this person can open, each with its reason, plus "Grant direct access".
  - Account actions: resend invite, send reset email, set temporary password, disable or enable, sign out everywhere, disconnect GitHub (the person must connect again at next sign-in), and make super admin (with a confirmation).
  - Recent activity: audit entries about this person, including refused app access.

### Cohorts

- **List:** grouped by organization, with name, students, admins, invites pending, apps granted and status. Archived cohorts are hidden unless the Archived filter is on.
- **Cohort page:**
  - Members table: name, email, GitHub, role (an inline dropdown), status and last sign-in.
  - Checkboxes for bulk actions: change role, resend invites, remove.
  - **Add member:** one email field that suggests existing people. An unknown email reveals a Name field and sends an invite. This replaces today's form, where "New accounts only" fields are silently ignored for existing users.
  - **Apps:** the apps this cohort can open, with grant and revoke.
  - **Readiness bar:** for example "24 of 30 accepted their invite · 3 haven't connected GitHub". This shows when a cohort is ready to switch over.
  - Archive cohort. Archived cohorts leave the default lists and are marked archived in tokens. Members keep their app access as alumni.
- **CSV import (three steps):**
  1. Upload or paste a file with columns `email, name`, and optional `role`. Role defaults to student.
  2. Preview. Rows are sorted into New (will be invited), Existing (will be added), Already a member (no change) and Problems (bad email, duplicate row). Nothing is saved yet.
  3. Confirm. A results page shows counts and lists any invites that failed to send, each with Resend.

### Apps

- **List:** name, home URL, type, who has access ("3 cohorts, 2 people · 87 can sign in"), status and last used.
- **Register app:** name, home URL, description, redirect URIs and type.
- **Setup panel, shown once after registering:** issuer, discovery URL, client ID, and the client secret with a Copy button. The page asks "I've saved the secret" before you can leave it. It also lists the scopes to request and gives a ready-to-paste env block:

```
OIDC_ISSUER=https://id.zipcode.rocks
OIDC_CLIENT_ID=taskfolio
OIDC_CLIENT_SECRET=<shown once>
OIDC_REDIRECT_URL=https://tasking.zipcode.rocks/auth/callback
OIDC_SCOPES=openid profile email cohorts
```

- **App page, Access tab:**
  - The cohorts and people granted, each with add and remove.
  - A live count of who can sign in.
  - **Check a person:** enter an email to get yes or no with the reason, such as "No: Sam is not in any cohort that can open TaskFolio".
- **App page, Settings tab:** edit name, home URL and redirect URIs. Rotate secret, which shows the new secret once and warns that the old one stops working immediately. Disable app.

### Organizations

- **List:** each org with its cohorts and org admins.
- **Org page:**
  - Cohorts, with create and archive.
  - Org admins (lead instructors), with add and remove.
  - Rename. The slug cannot be edited once cohorts exist, because apps receive it in tokens.

### Activity

- An audit log, newest first: when, who, what and on what. Filters: person, cohort, app, action.
- Recorded actions: invites, membership and role changes, grants and revokes, resets, disables, secret rotations, super-admin changes and refused app access.

### Settings

- **Email:** SMTP connection status, the From address, a "Send test email" button and the outbox, with failures listed first.
- **Super admins:** add and remove.
- **Read-only facts:** issuer URL (https://id.zipcode.rocks), discovery URL, the signing key ID, and whether the GitHub OAuth app is configured.

## Student and instructor pages

Students and instructors see only their own account in Keystone. Most of the time they pass through it on the way into an app.

- **Sign in:** email and password, plus a "Forgot password?" link. When an app sends someone here, the page names it: "Sign in to continue to TaskFolio".
- **Set password** (from an invite or reset link): shows the email address, a password field, a confirm field and the length rule. An expired link offers "Email me a new link".
- **Complete your profile:** name and a Connect GitHub button, with a line explaining that course apps use the GitHub account to find the student's repositories.
- **My account** (replaces today's dashboard):
  - **My apps:** a tile for each app they can open, linking to its home URL.
  - My cohorts, with role badges.
  - Profile, where they can edit their name and reconnect GitHub.
  - Change password, and sign out everywhere.
- **No access:** the refusal page described under Access rule.

Cohort admins no longer manage rosters in Keystone, because super admins run onboarding. Their account page shows a read-only member list for each cohort they teach, so they can check who is enrolled.

## TaskFolio migration

> **Superseded.** TaskFolio was ported into Horizon rather than moved to Keystone; Horizon signs in through Keystone instead (see [Horizon-Partnership-Plan.md](Horizon-Partnership-Plan.md), Phases 2–3). Kept for history.

TaskFolio switches to Keystone sign-in in one cutover, once its cohorts have accepted their invites. One fix should ship now, independently: TaskFolio's session cookie holds only the user's numeric ID (`session=1`), so anyone can sign in as any user by editing the cookie. Its passwords are also stored in plain text. Replacing the cookie with a random session ID stored on the server closes the first problem today. The second goes away at cutover, when TaskFolio stops holding passwords at all.

| TaskFolio today | In Keystone |
| --- | --- |
| `username`, plain-text `password` | Email sign-in; TaskFolio keeps no password |
| `role = instructor` | Org admin (sees all) or cohort admin (own cohorts) |
| `role = student` | Cohort member with role student |
| `cohort_name` (Java11.2, Data6.2) | A Keystone cohort in an org such as `zcw` |
| `is_suspended` | Disabled account, or removed from the cohort |
| `is_current = 0` | Archived cohort |

Steps:

1. Export TaskFolio users to a CSV with columns `username, cohort_name, role` and an empty `email` column. Kris fills in the emails from the offline student applications, since TaskFolio has none.
2. In Keystone, create the org and one cohort per distinct `cohort_name`. Assign instructors as org admins or cohort admins.
3. Import each cohort's CSV. Invites go out, and each cohort page's readiness bar tracks accepted invites and connected GitHub accounts.
4. Register TaskFolio twice: once for production (`https://tasking.zipcode.rocks/auth/callback`) and once for local development (`http://localhost:<port>/auth/callback`). Grant the production app to the cohorts.
5. Change TaskFolio:
   - Add OpenID Connect sign-in using the authorization code flow with PKCE.
   - Add a `keystone_sub` column, matched to existing rows by username-to-email during the migration.
   - Set the role from claims at every sign-in.
   - Drop the password column and the instructor screens for adding and importing students.
   - Leave tasks, groups and templates unchanged.
6. Cut over once readiness is high enough, then turn off TaskFolio's own login form.

## Build order

The work splits into seven phases, each sized to become a few GitHub issues for the existing Copilot and PR workflow. Phases 1 to 5 are Keystone only. TaskFolio changes wait until phase 6, apart from the cookie fix in phase 0.

| Phase | Scope | Done when |
| --- | --- | --- |
| 0. TaskFolio cookie fix | Random server-side session IDs in TaskFolio | Editing the cookie no longer changes who you are |
| 1. Foundations | Neutral branding; numbered migrations; audit log; edit, disable and delete for people, cohorts, orgs and apps | Every entity can be edited, and every change appears in Activity |
| 2. App access | `app_grants`; the access rule in `/authorize`, refresh and `/introspect`; no-access page; app Access tab with "Check a person" | An ungranted user is refused TaskFolio-dev with a clear page |
| 3. Email | SMTP through MXroute; outbox; invites; forgot password; admin reset and temporary password; rate limiting; 7-day sessions | An invited test user sets a password from a real MXroute email |
| 4. Profile and claims | GitHub OAuth app and Connect GitHub first-sign-in step; org admins; `github` and `orgs` claims; archived cohorts; My apps page | The ID token matches the example under What apps receive |
| 5. Admin UX | People list and page; cohort table with bulk actions and readiness bar; CSV import with preview; app setup panel; global search; Settings | A 30-person cohort can be onboarded from one CSV with no database access |
| 6. TaskFolio cutover | Steps under TaskFolio migration | Students sign in to tasking.zipcode.rocks through Keystone |
