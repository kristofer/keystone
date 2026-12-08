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
- **Cohort admins** manage their cohort's membership and can create accounts
  for new students.

## Running

```sh
go build ./...
KEYSTONE_ADMIN_EMAIL=you@example.com KEYSTONE_ADMIN_PASSWORD='choose-a-long-password' \
  ./keystone -addr :8080 -db keystone.db -issuer http://localhost:8080
```

| Flag / env var                          | Default                 | Purpose                                   |
| --------------------------------------- | ----------------------- | ----------------------------------------- |
| `-addr` / `KEYSTONE_ADDR`               | `:8080`                 | Listen address                            |
| `-db` / `KEYSTONE_DB`                   | `keystone.db`           | SQLite database file                      |
| `-issuer` / `KEYSTONE_ISSUER`           | `http://localhost:8080` | Public base URL (use `https` in production) |
| `KEYSTONE_ADMIN_EMAIL`, `KEYSTONE_ADMIN_PASSWORD`, `KEYSTONE_ADMIN_NAME` | — | Create the first super admin if none exists |

Sign in at `/login`, then use **Organizations**, **Users** and **Clients** to
set things up. Cohort admins manage members from the dashboard.

Run Keystone behind TLS in production. With an `https` issuer the session cookie
is marked `Secure`.

### Docker

The `Dockerfile` builds a static binary and runs it as a non-root user in a
distroless image (~15 MB). The SQLite database (including the signing key) is
stored in the `/data` volume.

```sh
KEYSTONE_ADMIN_EMAIL=you@example.com KEYSTONE_ADMIN_PASSWORD='choose-a-long-password' \
  docker compose up --build -d
# or without compose:
docker build -t keystone .
docker run -d -p 8080:8080 -v keystone-data:/data \
  -e KEYSTONE_ISSUER=http://localhost:8080 \
  -e KEYSTONE_ADMIN_EMAIL=you@example.com -e KEYSTONE_ADMIN_PASSWORD='choose-a-long-password' \
  keystone
```

Set `KEYSTONE_ISSUER` to the public URL clients use (for example
`https://id.twinarrows.ai` behind a TLS-terminating proxy). The admin variables
are only read when no super admin exists, so they can be removed after the
first start. `docker compose down -v` deletes the data volume.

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
  also require grants after upgrading. The profile-completion check is not yet
  enforced; GitHub account linking is planned for a later phase.
- **Scopes**: `openid`, `profile` (`name`, `preferred_username`), `email`,
  `cohorts` (`cohorts` and `super_admin` claims), `offline_access` (refresh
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
logout, dynamic client registration, signing key rotation, login rate limiting,
and email verification.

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
| `-issuer` / `KEYSTONE_ISSUER` | `http://localhost:8080` | Public Keystone issuer URL |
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
