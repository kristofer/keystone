# keystone

A simple identity provider for CodeHavn projects.

Keystone is an OAuth 2.0 authorization server with an OpenID Connect identity
layer. CodeHavn applications use it to authenticate students, cohort admins,
super admins and services, and receive an ID token describing who the user is
and which cohorts they belong to.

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
  ./keystone -addr :9210 -db keystone.db -issuer http://localhost:9210
```

| Flag / env var                          | Default                 | Purpose                                   |
| --------------------------------------- | ----------------------- | ----------------------------------------- |
| `-addr` / `KEYSTONE_ADDR`               | `:9210`                 | Listen address                            |
| `-db` / `KEYSTONE_DB`                   | `keystone.db`           | SQLite database file                      |
| `-issuer` / `KEYSTONE_ISSUER`           | `https://id.zipcode.rocks` | Public base URL (pass `http://localhost:9210` for local dev) |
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
docker run -d -p 9210:9210 -v keystone-data:/data \
  -e KEYSTONE_ISSUER=http://localhost:9210 \
  -e KEYSTONE_ADMIN_EMAIL=you@example.com -e KEYSTONE_ADMIN_PASSWORD='choose-a-long-password' \
  keystone
```

Set `KEYSTONE_ISSUER` to the public URL clients use (for example
`https://id.zipcode.rocks` behind a TLS-terminating proxy). The admin variables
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
- **Scopes**: `openid`, `profile` (`name`, `preferred_username`), `email`,
  `cohorts` (`cohorts` and `super_admin` claims), `offline_access` (refresh
  token, rotated on every use).
- Services authenticate with `client_credentials`; resource servers validate
  tokens with `/introspect`.

Example `cohorts` claim:

```json
"cohorts": [
  {"org": "codehavn", "cohort": "java-2026", "name": "Java 2026", "role": "student"},
  {"org": "codehavn", "cohort": "go-2026", "name": "Go 2026", "role": "admin"}
],
"super_admin": false
```

Keystone serves first-party CodeHavn apps, so it does not show a consent
screen. Not yet supported: consent, `prompt=login`/`max_age`, RP-initiated
logout, dynamic client registration, signing key rotation, login rate limiting,
and email verification.

## Development

See [AGENTS.md](AGENTS.md) for the development and GitHub agent workflow.

```sh
go test -race ./...
go vet ./...
go build ./...
```
