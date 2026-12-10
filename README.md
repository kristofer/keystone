# keystone

A simple identity provider for applications.

Keystone is an OAuth 2.0 authorization server with an OpenID Connect identity
layer. Applications use it to authenticate users, instructors, super admins
and services, and receive an ID token describing who the user is and which
cohorts they belong to.

## Model

- **Super admins** manage **organizations**, users and OAuth clients.
- An **organization** contains many **cohorts** (course offerings).
- A **cohort** has many members. Each member is a `student`, a `ta` or an
  `instructor` (called `admin` before schema version 7, which renames it). A
  user can belong to any number of cohorts.
- **Instructors** can view their cohort's roster and verify members' email
  addresses. **TAs** can view the roster only. Organization admins (lead
  instructors) can do what instructors do for every cohort in their
  organization. Super admins manage memberships and create accounts.

## Running

```sh
go build ./...
KEYSTONE_ADMIN_EMAIL=you@example.com KEYSTONE_ADMIN_PASSWORD='choose-a-long-password' \
  ./keystone -addr :9210 -db keystone.db -issuer http://localhost:9210
```

| Flag / env var                          | Default                 | Purpose                                   |
| --------------------------------------- | ----------------------- | ----------------------------------------- |
| `-addr` / `KEYSTONE_ADDR`               | `:9210`                 | Listen address                            |
| `-db` / `KEYSTONE_DB`                   | `keystone.db`           | SQLite database file                      |
| `-issuer` / `KEYSTONE_ISSUER`           | `https://id.zipcode.rocks` | Public base URL (pass `http://localhost:9210` for local dev) |
| `KEYSTONE_ADMIN_EMAIL`, `KEYSTONE_ADMIN_PASSWORD`, `KEYSTONE_ADMIN_NAME` | — | Create the first super admin if none exists |
| `KEYSTONE_SMTP_HOST` | — | SMTP server hostname |
| `KEYSTONE_SMTP_PORT` | `587` | SMTP port: 587 (STARTTLS) or 465 (implicit TLS) |
| `KEYSTONE_SMTP_USER`, `KEYSTONE_SMTP_PASSWORD` | — | SMTP credentials |
| `KEYSTONE_MAIL_FROM` | — | Sender address, e.g. `Keystone <noreply@example.com>` |
| `KEYSTONE_GITHUB_CLIENT_ID`, `KEYSTONE_GITHUB_CLIENT_SECRET` | — | GitHub OAuth app credentials for profile connection |
| `KEYSTONE_FAKE_GH`, `KEYSTONE_FAKE_GH_PATTERN` | off | Test GitHub identities for mock people (see [Test GitHub identities](#test-github-identities)) |
| `KEYSTONE_SEED_FILE` | — | Development only: JSON of orgs, people and apps loaded into an empty database (see `dev/seed.json`) |
| `KEYSTONE_SEED_ALLOW_REMOTE` | — | Set to `1` to allow seeding with a non-loopback issuer |

Sign in at `/login`, then use **Organizations**, **Users** and **Clients** to
set things up. Instructors and TAs can view rosters from the dashboard; super
admins manage their memberships. Super admins can set a password on a person's page;
the person must change it at their next sign-in, and existing sessions and
grants are revoked. Super admins can mark an email verified on that page;
instructors and organization admins can do so for members on an active cohort's
roster. Verify the address out of band first: this asserts `email_verified` to
applications. Verification does not activate an invited or disabled account.

### Local multi-app development

`KEYSTONE_SEED_FILE=dev/seed.json` loads a known set of organizations, cohorts,
people (`admin@`, `ivy@` instructor, `tia@` TA, `sam@` student and `pat@` public
learner, all `@example.com` with password `devpassword123` and a connected
GitHub) and apps with fixed client IDs and secrets (`horizon-dev`,
`scaena-dev`, `billboard-dev`) into an **empty** database, so Horizon and Scaena
can sign in against a real local Keystone:

```sh
KEYSTONE_SEED_FILE=dev/seed.json ./keystone -addr :9210 -db dev.db -issuer http://localhost:9210
```

`horizon-dev` matches Horizon's development defaults (`http://localhost:9209`,
callback `/auth/keystone/callback`); see Horizon's `docs/keystone-dev.md`.

The file is ignored, with a log line, once the database has any people, orgs
or apps. Keystone refuses to start with a seed file and a non-loopback issuer
unless `KEYSTONE_SEED_ALLOW_REMOTE=1`, so dev secrets don't reach production.
A bad file stops startup and leaves the database untouched.

Run Keystone behind TLS in production. With an `https` issuer the session cookie
is marked `Secure`.

Login and forgot-password attempts are limited independently per IP and per
account, including successful attempts. Login allows 20 attempts per IP and 5
per account in 15 minutes; forgot-password allows 10 per IP and 3 per account
in one hour. Windows begin with the first attempt. Limit responses use HTTP 429
and `Retry-After`. Counters are bounded, held in memory per server instance, and
reset on restart; instances do not share counters. When the counter capacity is
full, new keys are denied until space expires.

IP limits use the direct connection's `RemoteAddr`, never `X-Forwarded-For` or
other proxy headers. Behind a reverse proxy, all users may therefore share the
proxy's IP limit; configure appropriate rate limiting at the trusted edge.

### Docker

The `Dockerfile` builds a static binary and runs it as a non-root user in a
distroless image (~15 MB). The SQLite database (including the signing key) is
stored in the `/data` volume.

```sh
KEYSTONE_ADMIN_EMAIL=you@example.com KEYSTONE_ADMIN_PASSWORD='choose-a-long-password' \
  docker compose up --build -d
# or without compose:
docker build -t keystone .
docker run -d -p 9210:9210 -v keystone-data:/data \
  -e KEYSTONE_ISSUER=http://localhost:9210 \
  -e KEYSTONE_ADMIN_EMAIL=you@example.com -e KEYSTONE_ADMIN_PASSWORD='choose-a-long-password' \
  keystone
```

Set `KEYSTONE_ISSUER` to the public URL clients use (for example
`https://id.zipcode.rocks` behind a TLS-terminating proxy). The admin variables
are only read when no super admin exists, so they can be removed after the
first start. `docker compose down -v` deletes the data volume.

Configure all SMTP variables to enable account invitations, password resets,
and test mail from **Email settings**. Messages are recorded in the SQLite
outbox before delivery; failed messages can be retried from that page. SMTP
connections require TLS (STARTTLS on port 587 or implicit TLS on port 465).
Without SMTP configuration, invite/reset messages remain visible as failed in
the outbox. Sessions last seven days.

To onboard a cohort, open **Cohorts**, select the cohort and choose **Import
CSV**. Upload or paste UTF-8 CSV with `email,name` and an optional `role`
(`student` by default, or `admin`), up to 100 rows and 128 KiB. Preview
classifies new people, existing people, existing members and problem rows
without saving changes. Confirm to add valid rows and queue invitations; the
results page shows delivery status and lets you retry failed invitations.

Configure both GitHub credentials and register the OAuth app callback as
`<issuer>/github/callback` (for example `https://id.zipcode.rocks/github/callback`).
Use a separate GitHub OAuth app for localhost development. Only the public
GitHub profile is requested; the access token is not stored. Each GitHub
account may be connected to only one person. An administrator can disconnect
an account, requiring the person to connect again before accessing an app.

**Sign in with GitHub.** When GitHub is configured, the sign-in page offers
"Sign in with GitHub" for people who have connected their GitHub account. The
account is matched by GitHub's numeric user id, never by login name or email,
and this never creates an account. An invite link also offers "Continue with
GitHub": the person skips the password, their GitHub account is connected and
their email is marked verified (the invite link proved it). Such accounts have
no password: password sign-in fails with the usual message, and the dashboard
points them to **Forgot password** to add one. Disconnecting GitHub from an
account without a password leaves the person needing a reset link to get back
in. Starts are limited to 30 per IP address per 15 minutes, and each attempt is
bound to the starting browser by a short-lived cookie.

**Public sign-up.** An organization can let anyone create an account (used for
public learners in the `public-learners` organization). On the organization's
settings page, choose a **sign-up cohort**; sign-up is off until one is chosen.
The public link is `<issuer>/signup/<org-slug>`, and
`?client_id=<app id>` names the app to return to. Signing up creates an invited
account in that cohort (as a student) and sends the normal invite email, so the
person confirms their address and then sets a password or continues with GitHub.
Grant apps to the sign-up cohort as usual. After activation the dashboard shows
a one-time "Continue to <app>" link to that app's home URL. The page always
answers "Check your email", whether or not the address already has an account;
an invited address gets a fresh invite and an existing account is left alone.
Sign-up is limited to 10 attempts per IP address and 3 per email per hour.

### Test GitHub identities

Apps are only available to people with a connected GitHub account, which makes
mock cohorts of fake students impractical. For testing, a deployment can turn on
a namespace of test identities:

```sh
KEYSTONE_FAKE_GH=on
KEYSTONE_FAKE_GH_PATTERN=twaifake   # a prefix: twaifake1, twaifake2, …
```

- A test identity is the prefix plus a number without a leading zero, stored
  with GitHub ID `-<number>`. Real GitHub IDs are positive, so they never collide.
  While the flag is on, a test identity counts as a connected GitHub account.
- Test people sign in with a password; "Sign in with GitHub" never matches them.
  Use clearly fake addresses (for example `@example.com`) and set initial
  passwords, since invite emails to fake addresses can't be delivered.
- While the flag is on, a real GitHub account whose login is in the namespace
  can't be connected. Pick a prefix nobody would choose by accident.
- Turning the flag off is a kill switch: test identities count as not
  connected again (people see "Connect your GitHub account…"); nothing is deleted.
- A super admin assigns one on the person's page (**Assign test identity**;
  blank picks the next free number) and removes it with **Remove test
  identity**. Both are audited (`github_test_identity_assigned`,
  `github_test_identity_removed`) and appear in the directory change feed.
  People lists, rosters and the person page show a **Test identity** badge.
- Startup fails on an invalid setting and logs a warning while the flag is on.

To build a mock cohort in one step, import a CSV on the cohort's page with the
optional `github` and `password` columns (new people only; existing people are
added to the cohort unchanged):

```csv
email,name,role,github,password
mock1@example.com,Mock Student One,student,auto,mock-password-1
mock2@example.com,Mock Student Two,student,auto,mock-password-2
mock-ta@example.com,Mock TA,ta,twaifake50,mock-password-3
```

`auto` takes the next number after the highest in use. People with a password
are active at once and get no invite email. The preview never shows passwords,
and the CSV it carries to the confirm step is encrypted. The seed file
(`KEYSTONE_SEED_FILE`) also accepts `"github": "twaifake3"` without a
`github_id` while the flag is on.
  Leave it off in production except while testing.

## App contract (v1)

What apps (Horizon, Scaena, and others) can rely on. Details are in the
sections below; the cross-app plan is in
[Horizon-Partnership-Plan.md](Horizon-Partnership-Plan.md).

| Topic | Contract |
| --- | --- |
| Person key | `(iss, sub)`. `sub` is Keystone's user id as a string. Never match people by email, which can change. |
| Test identities | `github_test: true` (in the `profile` claims and directory person objects) marks a [test GitHub identity](#test-github-identities). Apps must not call GitHub for those logins. Omitted for real accounts. |
| Sign-in | Authorization code flow with PKCE via discovery (`/.well-known/openid-configuration`). People sign in with a password or GitHub; apps don't see which. |
| Scopes | `openid profile email cohorts`, plus `offline_access` only if the app needs refresh tokens. |
| `cohorts` claim | `[{org, cohort, name, role, archived}]`, `role` is `student`, `ta` or `instructor`. Plus `orgs` (`[{org, name, role: "instructor"}]`, lead instructors) and `super_admin`. |
| Cohort key | `org/cohort` slugs. An org slug is fixed once it has cohorts. |
| App access | Granted per app to cohorts and people. Apps get `access_denied` at `/authorize` when not granted; refresh and introspection recheck. |
| Directory | `/api/v1/cohorts`, `/api/v1/cohorts/{org}/{cohort}/members`, `/api/v1/changes` with a `directory.read` service token. |
| Service tokens | `client_credentials` with API scopes a super admin allows per app; one API (`aud`) per token. Receiving APIs check `active`, `aud` and `scope` with `/introspect`. Scopes: `directory.read` (aud `keystone`), `horizon.activity.write` and `horizon.board.write` (aud `horizon`). |
| Sign-out | Clear the app session, then send the browser to `end_session_endpoint` with `id_token_hint` and a registered `post_logout_redirect_uri`. |
| Public learners | Sign up at `/signup/public-learners` (when enabled) and join that org's sign-up cohort. |
| Local development | `KEYSTONE_SEED_FILE=dev/seed.json` gives fixed dev apps (`horizon-dev`, `scaena-dev`) and people. |

Changes that break this contract get a new version here and a note in the
release.

## OpenID Connect

Discovery: `GET /.well-known/openid-configuration`

| Endpoint            | Purpose                                                       |
| ------------------- | ------------------------------------------------------------- |
| `/authorize`        | Authorization code flow (`response_type=code`), PKCE `S256`    |
| `/token`            | `authorization_code`, `refresh_token`, `client_credentials`   |
| `/userinfo`         | Claims for a user access token (requires the `openid` scope)  |
| `/introspect`       | RFC 7662 token introspection for confidential clients        |
| `/jwks.json`        | RS256 public signing key                                      |

- **Clients** are registered by super admins. *Confidential* clients (server
  apps, services) get a secret shown once and authenticate with
  `client_secret_basic` or `client_secret_post`. *Public* clients (SPAs,
  native apps) have no secret and must use PKCE.
- Redirect URIs must match exactly and use `https` (or `http` on localhost).
- User access is denied by default. A super admin can grant an app to
  individual people or cohorts on its Access page; members of archived
  cohorts retain access. Super admins can enter enabled apps without a grant.
  Refresh and introspection recheck access, so removing a grant or membership
  takes effect without waiting for a refresh token to expire. Existing apps
  also require grants after upgrading. Everyone, including super admins, must
  connect GitHub before entering an app. Refresh and introspection also
  recheck profile completion.
- **Scopes**: `openid`, `profile` (`name`, `preferred_username`, `github`, and
  `github_test: true` for [test identities](#test-github-identities)), `email`,
  `cohorts` (`cohorts`, `orgs` and `super_admin` claims), `offline_access` (refresh
  token, rotated on every use).
- Services authenticate with `client_credentials`; resource servers validate
  tokens with `/introspect`.

#### Service tokens and API scopes

A confidential app can request a service token for one API at a time by
passing `scope` to `client_credentials`. A super admin chooses which API
scopes each app may request under **Apps → API access**.

| Scope | Audience (`aud`) | Allows |
| --- | --- | --- |
| `directory.read` | `keystone` | Reading cohorts, members and membership changes from Keystone |
| `horizon.activity.write` | `horizon` | Reporting learning activity events to Horizon |
| `horizon.board.write` | `horizon` | Creating and updating team board cards in Horizon |

```sh
curl -u "$CLIENT_ID:$CLIENT_SECRET" -d grant_type=client_credentials \
  -d scope="horizon.activity.write horizon.board.write" https://id.zipcode.rocks/token
```

- Requesting a scope the app does not hold, an unknown scope, a user scope
  such as `openid`, or scopes for two different APIs returns `invalid_scope`.
  Requesting no scope still returns a plain service token with an empty scope.
- `/introspect` returns `scope` and `aud` for the token. An API must check that
  `active` is true, `aud` names itself, and `scope` contains what the request
  needs.
- Removing any scope from an app revokes that app's current service tokens.
  Adding scopes leaves existing tokens alone. Changes are recorded in the
  audit log.
- API scopes are never released through user sign-in.

#### Directory API

Apps that need to know about people before they sign in (for example to
assign work to a whole cohort) read the directory with a `directory.read`
service token: `Authorization: Bearer <token>`. Responses are JSON. A missing
or invalid token returns `401`; a token for another API, without the scope, or
belonging to a user returns `403`.

| Endpoint | Returns |
| --- | --- |
| `GET /api/v1/cohorts` | `{cohorts: [{key, org, cohort, name, archived}], cursor}` |
| `GET /api/v1/cohorts/{org}/{cohort}/members` | `{cohort, members: [{sub, name, email, email_verified, github, github_test, status, super_admin, org_admin_of, role}], cursor}` |
| `GET /api/v1/changes?after=<cursor>&limit=<1-500>` | `{changes: [...], next, has_more}` |

`key` is `org/cohort`; `sub` matches the `sub` claim in tokens. To link
someone to a cohort's page in Keystone, use `/cohort/{org}/{cohort}`; it
redirects to the roster for people allowed to see it. To stay in sync, do a full read, keep the `cursor` it returned, then poll
`/api/v1/changes?after=<cursor>` and store each response's `next`. Each change
has `cursor`, `at`, `action`, `type` and the **current** state of what it
touched, so changes can be applied idempotently:

| `type` | Actions | Fields |
| --- | --- | --- |
| `person` | `user_created`, `user_invited`, `user_signed_up`, `user_updated`, `user_disabled`, `user_enabled`, `user_deleted`, `user_email_verified`, `profile_updated`, `github_connected`, `github_disconnected`, `user_super_admin_added`, `user_super_admin_removed` | `sub`, `person` |
| `membership` | `cohort_member_added`, `cohort_member_removed`, `cohort_member_role_changed` | `sub`, `cohort`, `member` (person plus `role`) |
| `cohort` | `cohort_created`, `cohort_updated`, `cohort_archived`, `cohort_unarchived` | `cohort`, `cohort_state` |
| `org_admin` | `org_admin_added`, `org_admin_removed` | `sub`, `org`, `person` (its `org_admin_of` is current) |

When the subject no longer exists (a deleted person, a removed membership),
the change has `"gone": true` and no state field. A deleted person's
memberships end with them.

Example `cohorts` claim:

```json
"cohorts": [
  {"org": "example-org", "cohort": "java-2026", "name": "Java 2026", "role": "student"},
  {"org": "example-org", "cohort": "go-2026", "name": "Go 2026", "role": "ta"},
  {"org": "example-org", "cohort": "py-2026", "name": "Python 2026", "role": "instructor"}
],
"orgs": [
  {"org": "example-org", "name": "Example Org", "role": "instructor"}
],
"super_admin": false
```

Cohort `role` is `student`, `ta` or `instructor`. `orgs` lists organizations
where the person is a lead instructor (an organization admin); their role
there is `instructor`, and they count as an instructor of every cohort in it.

Keystone serves first-party applications, so it does not show a consent
screen. Not yet supported: consent, `prompt=login`/`max_age`, back-channel or
front-channel logout, dynamic client registration, and signing key rotation.

### Signing out (RP-initiated logout)

Discovery advertises `end_session_endpoint` (`/end-session`). To sign someone
out of Keystone as well as the app, clear the app's own session and send the
browser to:

```
<issuer>/end-session?id_token_hint=<the ID token>&post_logout_redirect_uri=<registered URI>&state=<optional>
```

- `post_logout_redirect_uri` must exactly match one of the app's **Post-sign-out
  URIs** (Apps → Edit app; https, or http on localhost). The app is identified
  by `client_id` or the hint's audience; if both are given they must agree.
  Anything else shows an error and does not redirect.
- With a valid `id_token_hint` for the signed-in person (it may be expired),
  Keystone ends the session at once, then redirects with `state` appended.
  Without one, Keystone asks the person to confirm first, so other sites cannot
  sign people out.
- Signing out of Keystone does not revoke tokens the app already holds.

### Agent guide: integrating an application

When modifying an existing app to use Keystone:

1. Inventory its current login, sessions, user identifiers, authorization
   rules and logout behavior. Choose a server-side confidential client when
   the app can keep a secret; otherwise register a public client. Have a
   super admin register the app with its exact callback URL and grant access
   to the appropriate people or cohorts. Users must connect GitHub in
   Keystone before they can enter an app.
2. Configure the app with the Keystone issuer, client ID, exact redirect URI
   and, for confidential clients, the client secret from a secret manager.
   Never commit the secret or expose it to browsers. Use a separate client for
   each environment. Use HTTPS in production; HTTP redirects are accepted
   only for localhost/loopback development.
3. Use a maintained OIDC client library and issuer discovery. Start the
   authorization-code flow with `openid` and only the other scopes the app
   needs. Generate and validate per-login `state` and `nonce`; use PKCE
   `S256` with a fresh verifier, required for public clients and recommended
   for all clients. Bind these values to the initiating browser session.
   Exchange the code using the same redirect URI and verifier. Handle
   authorization errors and rejected or replayed callbacks safely.
4. Validate ID tokens using the discovered JWKS and an OIDC library: require
   RS256, the configured issuer and client audience, valid expiry and the
   expected nonce. Key local accounts by the pair `(iss, sub)`, not email,
   which can change. Plan an explicit, reviewed migration for linking existing
   accounts; do not silently link accounts solely by an unverified email.
5. Map `cohorts`, `orgs` and `super_admin` claims only if the `cohorts` scope
   is requested. Preserve the app's own authorization checks and deny access
   by default. Claims in an ID token are a snapshot: for decisions requiring
   current access, use a user access token with `/userinfo` or a confidential
   client with `/introspect`, and handle inactive, expired or revoked tokens.
   `email_verified` reflects Keystone's verification state, including manual
   administrator verification.
6. Store tokens and sessions securely, rotate the app session after login,
   protect state-changing requests against CSRF, and avoid tokens in URLs,
   logs or browser storage. Request `offline_access` only if needed and
   securely replace the refresh token on every rotation. Local logout must
   clear the app session; Keystone does not support RP-initiated logout.
7. Test a complete login and callback, invalid state/nonce and token validation,
   unauthorized users, revoked access, session expiry, logout and account
   migration. Exercise both local and deployed callback URLs. The
   `cmd/billboard` example shows a public PKCE client using `/userinfo`; it
   deliberately does not validate ID tokens and is not a production session
   implementation.

## Billboard example client

Billboard is a separate, single-page example application that signs in users
through Keystone. In Keystone's **Clients** page, register a **public** client
named Billboard with the exact redirect URI `http://localhost:8081/callback`.
Copy its client ID, then start Billboard in another terminal:

```sh
BILLBOARD_CLIENT_ID='<registered-client-id>' go run ./cmd/billboard
```

Visit `http://localhost:8081/` and sign in with a Keystone account. Billboard
uses authorization code flow with PKCE and checks Keystone's `/userinfo` on
every page request, so expired tokens and deleted users cannot access the page.
It keeps tokens and login sessions in memory; restarting Billboard signs users
out. It does not use or validate ID tokens: the user identity is obtained from
the configured Keystone server's `/userinfo` endpoint.

| Flag / env var | Default | Purpose |
| --- | --- | --- |
| `-addr` / `BILLBOARD_ADDR` | `:8081` | Listen address |
| `-issuer` / `KEYSTONE_ISSUER` | `http://localhost:9210` | Public Keystone issuer URL |
| `-url` / `BILLBOARD_URL` | `http://localhost:8081` | Public Billboard origin |
| `-client-id` / `BILLBOARD_CLIENT_ID` | — | Registered public client ID |

For deployment, use HTTPS for both public URLs and register
`<BILLBOARD_URL>/callback` exactly. HTTP is accepted only for loopback
development. Run Billboard behind a TLS-terminating proxy; its in-memory
sessions require a single instance.

## Development

See [AGENTS.md](AGENTS.md) for the development and GitHub agent workflow.

```sh
go test -race ./...
go vet ./...
go build ./...
```
