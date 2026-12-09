# keystone

A simple identity provider for applications.

Keystone is an OAuth 2.0 authorization server with an OpenID Connect identity
layer. Applications use it to authenticate users, cohort admins, super admins
and services, and receive an ID token describing who the user is and which
cohorts they belong to.

## Model

- **Super admins** manage **organizations**, users and OAuth clients.
- An **organization** contains many **cohorts** (course offerings).
- A **cohort** has many members. Each member is a `student` or a cohort
  `admin`. A user can belong to any number of cohorts.
- **Cohort admins** can view their cohort's roster. Super admins manage
  memberships and create accounts.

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

Sign in at `/login`, then use **Organizations**, **Users** and **Clients** to
set things up. Cohort admins can view rosters from the dashboard; super admins
manage their memberships.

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
- **Scopes**: `openid`, `profile` (`name`, `preferred_username`, `github`), `email`,
  `cohorts` (`cohorts`, `orgs` and `super_admin` claims), `offline_access` (refresh
  token, rotated on every use).
- Services authenticate with `client_credentials`; resource servers validate
  tokens with `/introspect`.

Example `cohorts` claim:

```json
"cohorts": [
  {"org": "example-org", "cohort": "java-2026", "name": "Java 2026", "role": "student"},
  {"org": "example-org", "cohort": "go-2026", "name": "Go 2026", "role": "admin"}
],
"super_admin": false
```

Keystone serves first-party applications, so it does not show a consent
screen. Not yet supported: consent, `prompt=login`/`max_age`, RP-initiated
logout, dynamic client registration, and signing key rotation.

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
