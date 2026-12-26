# ArchView

ArchView is a headless Go microservice that collects Docker daemon data, container and image inventory, and Linux host metrics, then exposes them over a JSON API protected by OAuth/OIDC.

It ships **no separate frontend**. Any number of separate sites, dashboards, or services can consume the API; each deployment is secured independently. The only built-in HTML pages are the Swagger UI at `/docs` and a small read-only update-status page at `/updates`.

## Features

- JSON API, plus a read-only HTML status page for the optional auto-updater
- OAuth 2.0 / OpenID Connect login with PKCE, state and nonce validation
- Non-OIDC OAuth 2.0 providers (for example GitHub) through userinfo
- Stateless, signed session cookies: no database, safe to run multiple replicas
- Machine-to-machine access with the OAuth 2.0 client credentials grant (no shared API keys)
- Bearer JWT validation against the provider's JWKS plus RFC 7662 introspection for opaque tokens
- Email/domain allowlists
- Configurable CORS, security headers, health and readiness probes
- Embedded OpenAPI specification with Swagger UI at `/docs`
- Standard library only — no third-party Go dependencies

## Endpoints

| Path | Auth | Description |
| --- | --- | --- |
| `GET /` | public | Service identity (`service`, `version`, `description`) as JSON |
| `GET /healthz` | public | Liveness probe; returns `503` when the configured Docker host is unreachable |
| `GET /readyz` | public | Readiness probe (also checks the identity provider) |
| `GET /docs` | public | Swagger UI |
| `GET /docs/openapi.yaml` | public | OpenAPI 3.1 specification |
| `GET /auth/config` | public | Auth mode and login/logout URLs |
| `GET /auth/login` | public | Starts the authorization code flow |
| `GET /auth/callback` | public | OAuth callback; sets the session cookie |
| `GET /auth/logout` | public | Clears the session cookie |
| `GET /auth/user` | protected | Current principal |
| `GET /api/architecture` | protected | Host overview with telemetry; optional `project` scopes it |
| `GET /api/docker` | protected | Docker daemon, container and image inventory |
| `GET /api/system` | protected | Linux host metrics |
| `GET /api/updates` | protected | Auto-update configuration, current selection and recent runs |
| `POST /api/updates/run` | protected (admin) | Runs the updater now; `{"force":true}` ignores dry-run |
| `GET /updates` | protected | Read-only HTML page showing the last update run |
| `POST /api/endpoints/{key}/prune-images` | protected (admin) | Prunes dangling images on a managed host; `?all=true` prunes all unused images |

Protected endpoints return `401` with a `WWW-Authenticate: Bearer` header when no valid credential is present.

`project` is optional. Without it, `/api/architecture` returns the **full host and Docker overview** (every container and image) with telemetry. Supplying `project` returns the project-scoped snapshot unless that project is selected for a full overview.

`FULL_DOCKER_PROJECTS` selects which projects receive the full overview. Set it to `1`, `true` or `all` (case-insensitive, surrounding whitespace ignored) to return the full overview for **every** request, with or without `project`. Otherwise it is a comma-separated list of project labels — not newline-separated. Labels are matched after alias normalisation, so `travelling`, `travelling-site`, `image-mosaic` and `photoprism` all arrive as the canonical `travelling-site`, while `rossmoney` and `rossmoney-me` arrive as `rossmoney_me`; matching is case-sensitive and surrounding spaces around each entry are trimmed. Because matching happens on the normalised label, `FULL_DOCKER_PROJECTS` must list `travelling-site`, not an alias. When a project matches, the endpoint returns the full host overview instead of the project-scoped snapshot.

Every overview and architecture response also carries an `endpoints` array with
absolute URLs for the instance that served the request, so a consumer can
discover the rest of the API:

```json
"endpoints": [
  {"name": "architecture", "url": "https://archview.example.com/api/architecture"},
  {"name": "docker", "url": "https://archview.example.com/api/docker"},
  {"name": "system", "url": "https://archview.example.com/api/system"},
  {"name": "healthz", "url": "https://archview.example.com/healthz"},
  {"name": "readyz", "url": "https://archview.example.com/readyz"},
  {"name": "docs", "url": "https://archview.example.com/docs"}
]
```

The URLs follow the request's scheme and host. `X-Forwarded-Proto` and
`X-Forwarded-Host` are honoured only when `TRUST_PROXY_HEADERS=true`, which is
the same rule used for login redirects and cookies.

## Response shape

Responses are deliberately limited to what the console needs. The API does not
return host internals or anything that could carry a secret:

- containers expose a 12-character ID, name, image, state, status and creation
  time only — no ports, commands, labels or mount counts;
- images expose repo tags, size, creation time and dangling state — no image
  ID, architecture or OS;
- the Docker daemon exposes its operating system, architecture, driver, CPU
  count, memory total and container/image counts — no kernel, root directory,
  server version or API version;
- `system` exposes CPU count, load average, memory, process count, disk byte
  totals and percentages, network byte counters, and the host's SSH password
  failures for the last hour (`failedLogins`, with `failedLoginsWindow` set to
  `"1h"`, plus a per-user breakdown in `failedLoginUsers`) — no kernel, uptime,
  architecture, mount points, filesystems or interface names. `failedLogins` is
  `null` when the host cannot report a count (the collector is absent, the file
  is missing or unreadable, or the host reported `unavailable`); it is never
  coerced to `0`. `failedLoginUsers` is always an array — never `null` — of
  `{"user","count"}` objects in count-descending order, at most 20 of them, and
  an entry is dropped when its `user` is not a non-empty string or its `count`
  is not a non-negative integer;
- the same `system` payload carries accepted SSH logins: `sshLogins` for the
  collector's hourly window and `sshLoginsToday` since local midnight, each with
  a per-user breakdown (`sshLoginUsers`, `sshLoginUsersToday`) and the daily
  window start (`sshLoginsTodaySince`);
- `NodeSummary.details` only carries a container's `image` and `state`.

`hostname` and `os` are kept deliberately so a dashboard can identify which host
it is viewing. Telemetry derives the same safe values.

The SSH failure count comes from
`<HOST_ROOT>/var/lib/ssh-failed-logins.txt`, a single line written by the host's
collector. A number is reported as-is; `unavailable`, an unreadable file, or a
host without the collector produces `"failedLogins": null` while the request
still succeeds.

The per-user breakdown comes from
`<HOST_ROOT>/var/lib/ssh-failed-users.json`, which the same collector writes:

```json
{"windowMinutes":60,"total":42,"users":[{"user":"root","count":30},{"user":"admin","count":12}]}
```

`failedLoginUsers` preserves the file's count-descending order and is truncated
to the first 20 entries. A missing, unreadable or malformed file, or a document
that does not match this shape, produces `"failedLoginUsers": []` — never
`null` — and the request still succeeds. Individual entries whose `user` is not
a non-empty string or whose `count` is not a non-negative integer are dropped.
Username values are never written to logs or error messages. The
`/api/architecture` telemetry block exposes the same values on `hosts[]` and
mirrors both `failedLogins` and `failedLoginUsers` into `metrics`.

Accepted SSH logins come from two further files the same collector writes.
`<HOST_ROOT>/var/lib/ssh-login-users.json` covers the hourly window:

```json
{"windowMinutes":60,"total":12,"users":[{"user":"root","count":9},{"user":"ross","count":3}]}
```

`sshLogins` reports its `total`, and `sshLoginUsers` its per-user entries, with
the same validation, ordering, 20-entry cap and never-`null` array behaviour as
`failedLoginUsers`. `<HOST_ROOT>/var/lib/ssh-logins-today.json` covers the time
since local midnight:

```json
{"date":"2026-11-03","since":"2026-11-03T00:05:00Z","total":497,"users":[{"user":"root","count":288}]}
```

`sshLoginsToday` reports its `total` and `sshLoginUsersToday` its per-user
entries, under the same rules. `sshLoginsTodaySince` carries the file's `since`
value verbatim when it parses as an RFC 3339 timestamp, and is `null`
otherwise. `sshLogins` and `sshLoginsToday` are `null` — never `0` — when the
file is missing, unreadable or malformed, or when `total` is not a non-negative
integer. A `total` supplied as a string, for example, is rejected. Usernames
are never written to logs or error messages. The `/api/architecture` telemetry
block exposes all five values on `hosts[]` and mirrors them into `metrics`
beside `failedLogins`.

## Quick start

```bash
go build ./cmd/archview

PORT=8080 \
DOCKER_HOST=tcp://socket-proxy:2375 \
HOST_PROC=/host/proc \
HOST_SYS=/host/sys \
HOST_ROOT=/host/root \
AUTH_MODE=none \
go run ./cmd/archview
```

`AUTH_MODE=none` is intended for local experiments only; the process logs a warning. See [Authentication](#authentication) for production configuration.

## Authentication

Every protected request must present **one** of:

| Credential | Use case |
| --- | --- |
| Signed session cookie | Browsers after the OAuth login flow |
| `Authorization: Bearer <access-token>` | Machines using the OAuth client credentials grant, or callers that already hold an OIDC access/ID token |

There are no static API keys: every machine gets its own token from the identity
provider, so a leaked credential can be revoked and rotated there without
touching ArchView.

### 1. Register an OAuth application

Create an application with your identity provider (Google, Microsoft Entra ID, Okta, Auth0, Keycloak, ...) and register the callback URL:

```text
https://archview.example.com/auth/callback
```

Request the `openid profile email` scopes.

### 2. Configure ArchView (OIDC)

```bash
AUTH_MODE=oidc
OAUTH_ISSUER=https://accounts.example.com
OAUTH_CLIENT_ID=archview
OAUTH_CLIENT_SECRET=replace-me
OAUTH_REDIRECT_URL=https://archview.example.com/auth/callback
OAUTH_SCOPES="openid profile email"

# 32+ random bytes, identical on every replica: openssl rand -base64 48
SESSION_SECRET=replace-with-a-long-random-value
SESSION_TTL=8h

# Optional allowlist. With both empty, any identity accepted by the provider
# can use the API.
OAUTH_ALLOWED_EMAILS=ross@example.com
OAUTH_ALLOWED_DOMAINS=example.com
```

The service fetches `/.well-known/openid-configuration` (or `OAUTH_DISCOVERY_URL`), validates the issuer, and caches the provider metadata and signing keys.

### 3. Non-OIDC OAuth 2.0 providers (GitHub example)

```bash
AUTH_MODE=oauth2
OAUTH_AUTHORIZATION_URL=https://github.com/login/oauth/authorize
OAUTH_TOKEN_URL=https://github.com/login/oauth/access_token
OAUTH_USERINFO_URL=https://api.github.com/user
OAUTH_EMAILS_URL=https://api.github.com/user/emails
OAUTH_SCOPES="read:user user:email"
OAUTH_SUBJECT_CLAIM=id
OAUTH_NAME_CLAIM=login
OAUTH_CLIENT_ID=...
OAUTH_CLIENT_SECRET=...
OAUTH_REDIRECT_URL=https://archview.example.com/auth/callback
SESSION_SECRET=...
```

In this mode ArchView exchanges the code (PKCE is always used), reads the userinfo endpoint, and resolves a verified email address if the provider hides it on the profile.


### 4. Browser / SPA integration

The API is cookie based, so a frontend on the **same site** can simply use credentials:

```js
const res = await fetch("https://archview.example.com/api/system", {
  credentials: "include"
});

if (res.status === 401) {
  // Send the user through the login flow; it returns to /auth/login?redirect=...
  window.location.href =
    "https://archview.example.com/auth/login?redirect=" +
    encodeURIComponent(window.location.href);
}
```

`GET /auth/login` redirects the browser to the provider. After the callback, the session cookie is set and the browser is sent back to `redirect` (relative paths or allowlisted absolute URLs only).

The callback URL is fixed by `OAUTH_REDIRECT_URL`; configure additional post-login targets with `OAUTH_ALLOWED_REDIRECT_URLS`.

For a frontend on a **different site**, either:

- call the API through a small backend-for-frontend that holds the session, or
- set `SESSION_COOKIE_SAMESITE=none` **and** `SESSION_COOKIE_SECURE=true` and list the frontend origin in `CORS_ALLOWED_ORIGINS`.

Session cookies are `HttpOnly`, `Secure` (by default), and signed with HMAC-SHA256. The session payload contains only the subject, email, name, picture, provider and expiry — no provider tokens — so replicas only need the shared `SESSION_SECRET`.

### 5. Machine-to-machine access (OAuth client credentials)

Services authenticate **to the identity provider**, not to ArchView, and send the
resulting access token as a bearer token:

```bash
# 1. Ask the identity provider for a token with the client credentials grant.
TOKEN=$(curl -s -X POST "$OAUTH_TOKEN_URL" \
  -u "$CLIENT_ID:$CLIENT_SECRET" \
  -d "grant_type=client_credentials" \
  -d "scope=archview:read" | jq -r .access_token)

# 2. Call ArchView with it.
curl -H "Authorization: Bearer $TOKEN" https://archview.example.com/api/system
```

ArchView validates the token and never stores a shared secret:

- **JWT access tokens** are verified against the provider JWKS (`exp`, `nbf`,
  `iss`, `aud`) exactly like human tokens. Use `OAUTH_M2M_AUDIENCES` when the
  provider issues a different `aud` for applications than `OAUTH_CLIENT_ID`.
- **Opaque access tokens** are validated through RFC 7662 introspection, enabled
  with `OAUTH_INTROSPECTION_URL`. Google service accounts issue opaque tokens;
  point it at `https://oauth2.googleapis.com/tokeninfo` with
  `OAUTH_INTROSPECTION_METHOD=GET` and `OAUTH_INTROSPECTION_AUTH_METHOD=none`.

Optional restrictions:

```bash
# Only these OAuth clients (Client IDs, not names) may call the API as machines.
OAUTH_M2M_CLIENTS=monitoring,ci
# Tokens must carry all of these scopes.
OAUTH_M2M_SCOPES=archview:read
```

Machine tokens bypass `OAUTH_ALLOWED_EMAILS`/`OAUTH_ALLOWED_DOMAINS` (they have no
email) and are governed by the two allowlists above. `/auth/user` reports them
with `"method": "client_credentials"` and `"sub": "client:<client_id>"`.

### 6. Bearer JWTs

In `oidc` mode, JWTs signed by the provider are accepted. ArchView verifies the signature against the provider JWKS and checks `exp`, `nbf`, `iss` and `aud`. Accepted audiences default to `OAUTH_CLIENT_ID` and can be extended with `OAUTH_AUDIENCES`.


## Endpoint management

ArchView can prune Docker images on the hosts it manages. It does not need SSH
or a new privileged daemon: each managed host is a Portainer endpoint, and
ArchView calls Portainer's Docker proxy API with a Portainer API key.

Configuration is explicit:

```bash
# Managed hosts: key=Portainer-endpoint-id pairs. A JSON array or object is
# also accepted. Empty disables endpoint management (the default).
ENDPOINTS=host1=1,host2=2
# Or:
# ENDPOINTS=[{"key":"host1","portainerEndpointId":1},{"key":"host2","portainerEndpointId":2}]
# ENDPOINTS={"host1":1,"host2":2}

# The Portainer hub and an API key that can reach its endpoints.
PORTAINER_URL=https://portainer.example.com:9443
PORTAINER_API_KEY=replace-with-a-portainer-api-key
# Only for a hub with a self-signed certificate on a trusted network.
PORTAINER_INSECURE_SKIP_VERIFY=false

# Destructive routes are limited to these identities. At least one list is
# required when authentication is enabled; both empty makes the route fail
# closed with 403. Client IDs are OAuth client IDs, not application names.
ENDPOINTS_ADMIN_EMAILS=admin@example.com
ENDPOINTS_ADMIN_CLIENTS=archview-cron

# The scope a machine token must carry to call a destructive endpoint-management
# route (default endpoints:admin). It is a second, narrower permission:
# archview:read alone never authorises a prune, even for an allowlisted client.
ENDPOINTS_ADMIN_SCOPE=endpoints:admin
```

`ENDPOINTS` is empty by default, so an unconfigured ArchView behaves exactly as
before. If `ENDPOINTS` is set but `PORTAINER_URL` or `PORTAINER_API_KEY` is
missing, the service refuses to start. If a request reaches the route without a
usable registry or admin configuration, it returns a clear error instead of
pretending to succeed.

The route is `POST /api/endpoints/{key}/prune-images` where `{key}` is the stable
key from `ENDPOINTS`. It requires an authenticated **administrator**:

- a session or bearer token whose email is in `ENDPOINTS_ADMIN_EMAILS`; or
- a client-credentials token whose client ID is in `ENDPOINTS_ADMIN_CLIENTS`
  **and** whose token carries the scope named by `ENDPOINTS_ADMIN_SCOPE`
  (default `endpoints:admin`).

Missing either the allowlist entry or the scope returns `403` with a message
saying which one. This is deliberate: `archview:read` is enough to read
telemetry, and must never be enough to delete images, however the allowlist is
configured. Other authenticated callers receive `403`.

> **`AUTH_MODE=none` leaves this route unauthenticated.** With authentication
> disabled the whole API is open, and that includes the image-prune route:
> anyone who can reach the port can delete images. Only use `AUTH_MODE=none` for
> local evaluation; otherwise enable authentication, or keep the port
> unreachable from untrusted networks.

By default only dangling images are pruned (Docker's
`filters={"dangling":["true"]}`). Pass `?all=true` to opt in to pruning every
unused image:

```bash
# Prune dangling images (safe default).
curl -sS -X POST \
  -H "Authorization: Bearer $TOKEN" \
  "https://archview.example.com/api/endpoints/host1/prune-images"

# Prune all unused images (aggressive; read the response before assuming it
# removed anything).
curl -sS -X POST \
  -H "Authorization: Bearer $TOKEN" \
  "https://archview.example.com/api/endpoints/host1/prune-images?all=true"
```

The response reports what Docker removed and how much space was reclaimed:

```json
{
  "endpoint": "host1",
  "portainerEndpointId": 1,
  "mode": "dangling",
  "imagesDeleted": [
    {"deleted": "sha256:..."},
    {"untagged": "app:old"}
  ],
  "deletedCount": 2,
  "spaceReclaimedBytes": 123456789
}
```

A non-2xx response from Portainer is returned as `502` with Portainer's status
and message; it is never reported as a successful prune. Unknown endpoint keys
return `404`, and a deployment with `ENDPOINTS` set but Portainer credentials
missing fails at startup rather than reporting a no-op success.

For the daily cron on a managed host, use a dedicated client-credentials client,
list its Client ID in `ENDPOINTS_ADMIN_CLIENTS`, grant it the `endpoints:admin`
permission as well as `archview:read`, and call the route with the token from
your identity provider. The token's `scope` must contain the value of
`ENDPOINTS_ADMIN_SCOPE`.


## Automatic container updates

ArchView can pull updated images and recreate opted-in containers on a daily
schedule. It is the hosted alternative to Watchtower and must **replace**
Watchtower on a host, not run alongside it: both would recreate the same
containers at different times. The feature is off by default and is scoped by a
container label, so enabling the scheduler on a host does nothing until that
label is added.

```bash
ARCHVIEW_AUTO_UPDATE=1
ARCHVIEW_UPDATE_SCHEDULE=04:30          # daily HH:MM in the container's TZ
ARCHVIEW_UPDATE_LABEL=archview.update=auto
ARCHVIEW_UPDATE_DRY_RUN=1               # pull and compare, never recreate
ARCHVIEW_UPDATE_EXCLUDE=panel,identity-provider
```

A container opts in by carrying the label:

```yaml
services:
  app:
    image: ghcr.io/acme/app:latest
    labels:
      - "archview.update=auto"
```

`ARCHVIEW_UPDATE_EXCLUDE` is a comma-separated list of container names, applied
**on top of** the built-ins. The updater always skips the ArchView container
itself (matched by container name or by the running container ID), any
socket-proxy container, and any Watchtower container.

At the scheduled time it lists running containers, selects only those carrying
the label, resolves each container's image tag and local image ID, pulls that
tag, and compares the resulting registry digest/ID with the local one. Only
images being considered are pulled. A changed digest (or changed image ID when
a registry omits `RepoDigests`) means the container is recreated: stop, remove,
create from the inspected configuration, start. Environment, bind mounts,
named volumes, networks, restart policy, labels and resource limits are copied
from the inspection, and volumes are never pruned. Images are never deleted.

`ARCHVIEW_UPDATE_DRY_RUN=1` still pulls and compares, but records
`would-update` instead of recreating. The last 20 runs are kept in memory.
`GET /api/updates` returns the configuration, the next run time, the current
selection (opted-in and excluded containers with reasons), and the recorded
runs. `POST /api/updates/run` runs immediately; it honours dry-run unless the
JSON body is `{"force":true}`. A manual run requires the same administrator as
the image-prune route: a human in `ENDPOINTS_ADMIN_EMAILS`, or a
client-credentials caller in `ENDPOINTS_ADMIN_CLIENTS` whose token carries
`ENDPOINTS_ADMIN_SCOPE`. `GET /updates` is a small read-only HTML view of the
last run and each container's outcome.

A failure for one container is logged at error level and recorded as
`failed: <reason>`; the run continues with the remaining containers. A failed
pull never stops the rest of the run.

### Docker permissions (privilege increase)

The updater needs Docker **write** access. ArchView itself still talks only to
the socket proxy; do not mount `/var/run/docker.sock` into the ArchView
container.

The shipped socket proxy is read-only (`POST=0`), so the feature cannot work
until the proxy is reconfigured. On a host where the first mate/operator
decides to enable it, the socket-proxy environment must include:

```yaml
CONTAINERS: "1"   # list and inspect containers
IMAGES: "1"       # inspect images
INFO: "1"
PING: "1"
VERSION: "1"
POST: "1"         # write access: create/start/stop/delete containers and pull
```

With linuxserver/socket-proxy, `POST=1` is what permits every non-`GET`/`HEAD`
call, including `POST /images/create`, `POST /containers/create`,
`POST /containers/{id}/start`, `POST /containers/{id}/stop` and
`DELETE /containers/{id}`. It cannot be expressed as a narrower flag: enabling
it is a **privilege increase** that lets anything on that proxy network create,
stop or delete containers. Do this only on hosts where the feature is being
turned on, and turn Watchtower off there so the two do not race. Changing a
host, a socket proxy or Watchtower is an operator decision outside this
feature's defaults.

## Troubleshooting login

`login state is missing or expired` means the callback arrived without the
`archview_oauth_state` cookie. The callback now logs the host, scheme, cookie
attributes and received cookie names, and the JSON response carries a `hint`.
The usual causes:

| Symptom | Fix |
| --- | --- |
| `SESSION_COOKIE_SECURE=true` but `/auth/login` is reached over http | Serve the login over https, or set `TRUST_PROXY_HEADERS=true` so `X-Forwarded-Proto: https` is honoured |
| Login starts on one host and the callback lands on another (`www.` vs apex, http vs https) | Use the same hostname as `OAUTH_REDIRECT_URL` for both steps |
| `SESSION_COOKIE_SAMESITE=strict` | The state cookie is forced to `lax`; the setting only affects the session cookie now |
| The provider consent screen (MFA, account chooser) takes longer than the state lifetime | Raise `OAUTH_STATE_TTL` (default `10m`, maximum `1h`) |
| Multiple replicas with different `SESSION_SECRET` values | Share one secret; otherwise the error is `login state is invalid or expired` |
| Reverse proxy mounts ArchView under a path prefix | The state cookie is scoped to `/`, so it is sent to `/prefix/auth/callback` |

For Google specifically:

- `OAUTH_ISSUER=https://accounts.google.com` is correct; ID tokens that carry
  `iss: accounts.google.com` (without the scheme) are accepted too.
- `OAUTH_REDIRECT_URL` must match the authorised redirect URI byte for byte
  (`https://…/auth/callback`, no trailing slash).
- Google does not implement the client credentials grant. For machine access use
  a service account and validate its opaque token through
  `OAUTH_INTROSPECTION_URL=https://oauth2.googleapis.com/tokeninfo` with
  `OAUTH_INTROSPECTION_METHOD=GET` and `OAUTH_INTROSPECTION_AUTH_METHOD=none`.

## Configuration reference

### Runtime

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` | `8080` | HTTP listen port |
| `DOCKER_HOST` | — | Docker endpoint, e.g. `tcp://socket-proxy:2375` |
| `DOCKER_SOCKET` | `/var/run/docker.sock` | Unix socket used when `DOCKER_HOST` is empty |
| `DOCKER_API_VERSION` | `v1.41` | Docker API version prefix |
| `HOST_PROC` | `/host/proc` | Mounted host `/proc` |
| `HOST_SYS` | `/host/sys` | Mounted host `/sys` |
| `HOST_ROOT` | `/host/root` | Mounted host root (for disk stats and `/var/lib/ssh-failed-logins.txt` / `ssh-failed-users.json`) |
| `CORS_ALLOWED_ORIGINS` | — | Comma-separated exact origins; empty means same-origin only |
| `TRUST_PROXY_HEADERS` | `false` | Honour `X-Forwarded-Proto`/`X-Forwarded-Host` |
| `FULL_DOCKER_PROJECTS` | — | `1`, `true` or `all` returns the full host and Docker overview for every request; otherwise a comma-separated list of normalised project labels that receive it, matched case-sensitively after trimming |
| `ARCHVIEW_AUTO_UPDATE` | `0` | `1` starts the daily label-scoped container updater; `0` leaves the scheduler disabled |
| `ARCHVIEW_UPDATE_SCHEDULE` | `04:30` | Daily run time as `HH:MM` in the container's `TZ` |
| `ARCHVIEW_UPDATE_LABEL` | `archview.update=auto` | Container label (key or key=value) that opts a container in |
| `ARCHVIEW_UPDATE_DRY_RUN` | `0` | `1` pulls and compares but never recreates; manual runs can override with `{"force":true}` |
| `ARCHVIEW_UPDATE_EXCLUDE` | — | Comma-separated container names to skip in addition to the built-in ArchView, socket-proxy and Watchtower exclusions |
| `ENDPOINTS` | — | Managed hosts as comma-separated `key=Portainer-endpoint-id` pairs, or a JSON array/object. Empty disables endpoint management |
| `PORTAINER_URL` | — | Portainer hub base URL; required when `ENDPOINTS` is non-empty |
| `PORTAINER_API_KEY` | — | Portainer API key used for endpoint-management calls; required when `ENDPOINTS` is non-empty |
| `PORTAINER_INSECURE_SKIP_VERIFY` | `false` | Skip TLS verification for a Portainer hub with a self-signed certificate |
| `ENDPOINTS_ADMIN_EMAILS` | — | Comma-separated emails allowed to call endpoint-management routes |
| `ENDPOINTS_ADMIN_CLIENTS` | — | Comma-separated OAuth client IDs allowed to call endpoint-management routes |
| `ENDPOINTS_ADMIN_SCOPE` | `endpoints:admin` | Scope a machine token must carry in addition to the client allowlist; `archview:read` alone is not enough |

### Authentication

| Variable | Default | Description |
| --- | --- | --- |
| `AUTH_MODE` | inferred | `none`, `oidc` or `oauth2`; empty infers from the values below |
| `OAUTH_ISSUER` | — | OIDC issuer (enables discovery) |
| `OAUTH_DISCOVERY_URL` | issuer + `/.well-known/openid-configuration` | Explicit discovery document |
| `OAUTH_AUTHORIZATION_URL` | from discovery | Explicit authorization endpoint |
| `OAUTH_TOKEN_URL` | from discovery | Explicit token endpoint |
| `OAUTH_USERINFO_URL` | from discovery | Explicit userinfo endpoint |
| `OAUTH_EMAILS_URL` | — | Optional verified-email endpoint (GitHub style) |
| `OAUTH_JWKS_URL` | from discovery | Explicit JWKS URL |
| `OAUTH_END_SESSION_URL` | from discovery | Provider logout endpoint for `?federated=1` |
| `OAUTH_CLIENT_ID` | — | Required when auth is enabled |
| `OAUTH_CLIENT_SECRET` | — | Client secret (public clients may omit it) |
| `OAUTH_REDIRECT_URL` | derived from the request | Must match the provider registration |
| `OAUTH_SCOPES` | `openid profile email` for OIDC | Space or comma separated |
| `OAUTH_TOKEN_AUTH_METHOD` | `client_secret_basic` | `client_secret_basic`, `client_secret_post` or `none` |
| `OAUTH_SUBJECT_CLAIM` | `sub` | Claim used as the principal subject |
| `OAUTH_EMAIL_CLAIM` | `email` | Email claim |
| `OAUTH_NAME_CLAIM` | `name` | Display name claim |
| `OAUTH_PICTURE_CLAIM` | `picture` | Avatar claim |
| `OAUTH_ALLOWED_EMAILS` | — | Comma-separated exact email allowlist |
| `OAUTH_ALLOWED_DOMAINS` | — | Comma-separated domains (subdomains included) |
| `OAUTH_AUDIENCES` | `OAUTH_CLIENT_ID` | Accepted `aud` values for human bearer JWTs |
| `OAUTH_M2M_AUDIENCES` | `OAUTH_AUDIENCES` | Accepted `aud` values for machine (client credentials) tokens |
| `OAUTH_M2M_CLIENTS` | — | Comma-separated client IDs allowed to call the API as machines |
| `OAUTH_M2M_SCOPES` | — | Comma-separated scopes a machine token must carry |
| `OAUTH_INTROSPECTION_URL` | — | RFC 7662 introspection endpoint for opaque access tokens |
| `OAUTH_INTROSPECTION_METHOD` | `POST` | `POST` (RFC 7662) or `GET` (Google tokeninfo) |
| `OAUTH_INTROSPECTION_AUTH_METHOD` | `client_secret_basic` | `client_secret_basic`, `client_secret_post` or `none` |
| `OAUTH_STATE_TTL` | `10m` | Lifetime of the OAuth state cookie (maximum `1h`) |
| `SESSION_SECRET` | — | 32+ bytes; signs session and OAuth state cookies |
| `SESSION_TTL` | `8h` | Session lifetime (maximum `720h`) |
| `SESSION_COOKIE_NAME` | `archview_session` | Session cookie name |
| `SESSION_COOKIE_DOMAIN` | — | Optional cookie domain |
| `SESSION_COOKIE_SECURE` | `true` | Set `false` only for plain-HTTP development |
| `SESSION_COOKIE_SAMESITE` | `lax` | `lax`, `strict` or `none` |
| `OAUTH_POST_LOGIN_REDIRECT` | `/` | Default post-login destination |
| `OAUTH_POST_LOGOUT_REDIRECT` | — | Default post-logout destination |
| `OAUTH_ALLOWED_REDIRECT_URLS` | — | Absolute URLs allowed for `?redirect=` (scheme + host + optional path prefix) |
| `OAUTH_ALLOW_INSECURE_HTTP` | `false` | Allow `http://` provider endpoints (local development only) |
| `OAUTH_HTTP_TIMEOUT` | `10s` | Timeout for provider requests |

`SESSION_SECRET` must be identical on every replica. Rotating it invalidates all sessions (users simply log in again).


## Deploy with Docker Compose

```yaml
services:
  socket-proxy:
    image: lscr.io/linuxserver/socket-proxy:latest
    environment:
      CONTAINERS: "1"
      IMAGES: "1"
      INFO: "1"
      PING: "1"
      POST: "0"
      VERSION: "1"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
    read_only: true
    tmpfs:
      - /run

  archview:
    image: ghcr.io/YOUR_ORG_OR_USER/archview:latest
    env_file:
      - stack.env
    ports:
      - "8080:8080"
    volumes:
      - /proc:/host/proc:ro
      - /sys:/host/sys:ro
      - /:/host/root:ro
    depends_on:
      - socket-proxy
    restart: unless-stopped
    healthcheck:
      test: ["CMD-SHELL", "wget -qO- http://127.0.0.1:8080/healthz >/dev/null || exit 1"]
      interval: 30s
      timeout: 5s
      retries: 3
```

The socket proxy is the only container that mounts `/var/run/docker.sock`. ArchView only needs read-only host mounts.

Note: `docker-compose.local.yml`, `docker-compose.dev.yml`, and `docker-compose.edge.yml` are the compose files the three deployments run (local, dev, and edge); `docker-compose.portainer.yml` is the stale main-server stack — edit the right one.

## This deployment: archview.example.com

`docker-compose.portainer.yml` is the stack used for `archview.example.com`. It
joins the external `proxy` network at a fixed address (`172.18.0.10`) and
listens on port `8083`; the host's Nginx Proxy Manager instance terminates TLS
for `archview.example.com` and forwards to that address. ArchView trusts the
proxy's `X-Forwarded-Proto`/`X-Forwarded-Host` headers, which is why the login
redirect sent to the identity provider uses `https://` and the public hostname
instead of the container's own address.

`stack.env` for that stack:

```ini
PORT="8083"

DOCKER_HOST=tcp://socket-proxy:2375
DOCKER_API_VERSION="v1.44"
HOST_PROC=/host/proc
HOST_SYS=/host/sys
HOST_ROOT=/host/root

# --- Login ---------------------------------------------------------------
# Auth0 tenant issuer (Auth0 publishes it with a trailing slash).
AUTH_MODE=oidc
OAUTH_ISSUER=https://<tenant>.auth0.com/
OAUTH_CLIENT_ID=archview
OAUTH_CLIENT_SECRET=replace-me
# Must match the callback registered with Auth0 byte for byte.
OAUTH_REDIRECT_URL=https://archview.example.com/auth/callback
OAUTH_SCOPES="openid profile email"
# Optional: restrict who may log in.
OAUTH_ALLOWED_EMAILS=you@example.com
# Where the browser lands after logging in ("/" shows the JSON service identity).
OAUTH_POST_LOGIN_REDIRECT=/

# 32+ random bytes: openssl rand -base64 48. Identical on every replica.
SESSION_SECRET=replace-with-at-least-32-random-bytes
SESSION_TTL=8h
SESSION_COOKIE_SECURE=true
SESSION_COOKIE_SAMESITE=lax

# Machine-to-machine client used by the example.com CMS (/api/architecture
# proxy). Access tokens are issued by Auth0 for the API identifier below: their
# aud is https://archview.example.com/api, their azp is the Client ID of the
# "cms" application and their scope contains archview:read.
# Takes the Auth0 Client ID of the "cms" application (the opaque value from its
# Settings), not the application name.
OAUTH_M2M_CLIENTS=<cms-app-client-id>
OAUTH_M2M_SCOPES=archview:read
OAUTH_M2M_AUDIENCES=https://archview.example.com/api

TRUST_PROXY_HEADERS=true
```

Steps to bring it up:

1. In Auth0, create a **Regular Web Application** named `archview` and register
   `https://archview.example.com/auth/callback` as an allowed callback URL.
   `OAUTH_CLIENT_ID` and `OAUTH_CLIENT_SECRET` are its Client ID and Client
   Secret; `OAUTH_REDIRECT_URL` is that same callback URI.
2. Create an **API** whose identifier is `https://archview.example.com/api` and
   define two permissions: `archview:read` for the read-only API, and
   `endpoints:admin` for the destructive endpoint-management routes. Enable
   *Add Permissions in the Access Token* so permissions appear in the token's
   `scope`. `endpoints:admin` is a second, narrower permission:
   `archview:read` alone no longer authorises a prune, even for a client that
   is listed in `ENDPOINTS_ADMIN_CLIENTS`.
3. Create a **Machine-to-Machine Application** named `cms` and authorize it for
   that API with `archview:read`. `OAUTH_M2M_CLIENTS` takes its Client ID — the
   opaque value from the application's Settings, not its name — while
   `OAUTH_M2M_SCOPES` holds the required permission and `OAUTH_M2M_AUDIENCES`
   the API identifier.
4. For a machine caller that prunes images (for example the daily cron), create
   a separate **Machine-to-Machine Application**, authorize it for the API with
   both `archview:read` and `endpoints:admin`, and list its Client ID in
   `ENDPOINTS_ADMIN_CLIENTS`. Its tokens must carry the `endpoints:admin`
   scope, which is what `ENDPOINTS_ADMIN_SCOPE` checks.
5. Put the values above in the stack's `stack.env` in Portainer and deploy
   `docker-compose.portainer.yml`.
6. Create a **proxy host** in Nginx Proxy Manager for `archview.example.com`
   pointing at `172.18.0.10:8083`, and pass `Host`, `X-Forwarded-Proto` and
   `X-Forwarded-For` through unchanged.
7. Store the CMS client ID and secret in the CMS stack as
   `ARCHVIEW_CLIENT_ID`/`ARCHVIEW_CLIENT_SECRET`, with
   `ARCHVIEW_URL=https://archview.example.com`. The CMS exchanges them for a
   token at `https://<tenant>.auth0.com/oauth/token` with the
   client-credentials grant, `audience=https://archview.example.com/api` and
   `scope=archview:read`, then calls ArchView with the access token.

Auth0 issues signed JWT access tokens, so no `OAUTH_INTROSPECTION_*` settings
are needed: ArchView verifies them against the tenant JWKS. For an opaque-token
provider such as Google, configure `OAUTH_INTROSPECTION_URL` instead (Google
service accounts use `https://oauth2.googleapis.com/tokeninfo` with
`OAUTH_INTROSPECTION_METHOD=GET` and `OAUTH_INTROSPECTION_AUTH_METHOD=none`);
that is not this deployment because Auth0 access tokens are signed JWTs.

Verify the boundary:

```bash
# Anonymous API call is rejected and advertises the scheme.
curl -sI https://archview.example.com/api/architecture | grep -i www-authenticate

# The login entry point hands the browser to the identity provider.
curl -sI https://archview.example.com/auth/login | grep -i location

# A client-credentials token gets a full host snapshot without a browser session.
TOKEN=$(curl -s -X POST "https://<tenant>.auth0.com/oauth/token" \
  -H "Content-Type: application/json" \
  -d "{\"grant_type\":\"client_credentials\",\"client_id\":\"$ARCHVIEW_CLIENT_ID\",\"client_secret\":\"$ARCHVIEW_CLIENT_SECRET\",\"audience\":\"https://archview.example.com/api\",\"scope\":\"archview:read\"}" \
  | jq -r .access_token)
curl -s -H "Authorization: Bearer $TOKEN" \
  "https://archview.example.com/api/architecture" | head -c 200
```

The public site never calls ArchView from the browser: cross-site requests would
not carry the session cookie, so the CMS reaches the API from its own server
through `/api/architecture` and forwards the response. Open
`https://archview.example.com/auth/login` directly in a browser to use the
interactive login.

## Image publishing and stack redeploy

[`.github/workflows/docker-publish.yml`](.github/workflows/docker-publish.yml)
builds and publishes the multi-arch image on pushes to `main` or `dev`. Once
the manifest is published, the `pin` job updates the digest pins in both
private GitLab IaC repositories, and the deploy jobs then redeploy each single
ArchView stack. There are no webhooks to configure.

The `pin` job runs only for pushes to `main`. It reads the manifest digest from
the published `latest` tag, then checks the two repositories independently:

- `infrastructure-as-code` (GitLab project `89411107`): every compose file under
  `ansible/files/stacks/` that pins `ghcr.io/tekkifox/archview` is updated to
  the new digest. Because `main` is protected, the changes go through a branch
  and merge request, which is merged only after its pipeline succeeds. If every
  file already has the digest, no merge request is opened.
- `vortexservers_iac` (GitLab project `90586059`): the vortex compose file and
  its pin test are updated to the new digest in one direct commit to `main`,
  with `[skip ci]` so no pipeline starts. If both files already have the
  digest, no commit is made.

The pin job never triggers a pipeline or converge. The IaC and vortex deploy
playbooks sync each stack's plain compose file from updated `main` during the
deploy itself.

The fleet's stacks are Ansible-managed files on disk. The fleet deploy job runs
after `pin` once per host through a matrix on a GitHub-hosted runner that joins
the tailnet. Each run asks the fleet's deploy seat over SSH to pull and
recreate exactly the named single stack on exactly that host. The seat
validates the host and stack itself and refuses a stack the host does not
declare, so a wrong mapping fails loudly instead of silently doing nothing.

Vortex is not in the Ansible fleet inventory, so it deploys separately after
`pin` on a self-hosted runner labelled `vortexservers` through the collection's
built-in `fleet-deploy` wrapper for the single `vortex-archview` stack. The
wrapper's contract is `fleet-deploy <host> <stack> [deploy|restart]`, and the
workflow runs `sudo -n /usr/local/bin/fleet-deploy vortex vortex-archview deploy`.
Neither deploy job runs a converge.

The jobs are self-contained rather than calling reusable deploy workflows in
private infrastructure repositories, because a public repository cannot call a
reusable workflow stored in a private one — GitHub rejects it at workflow load,
before any job runs. The steps are duplicated here as the price of this
repository being public, so they must be kept in step with the reusable
workflows.

Each fleet host runs one stack named `<host>-archview` in the fleet inventory:

| Host | Stack |
| --- | --- |
| `deploy-seat` | `deploy-seat-archview` |
| `media-paseo` | `media-archview` |
| `storage` | `storage-archview` |
| `rossmoney` | `rossmoney-archview` |
| `photos` | `photos-archview` |
| `paseo` | `paseo-archview` |

The fleet matrix uses `fail-fast: false`, so one host failing does not cancel
the others. Repository secrets required by the pin and deploy jobs:

| Secret | Purpose |
| --- | --- |
| `IAC_TOKEN` | GitLab Maintainer bot token for `infrastructure-as-code` (project `89411107`) |
| `VORTEX_IAC_TOKEN` | GitLab API/write token for `vortexservers_iac` (project `90586059`) |
| `TS_AUTHKEY` | Tailnet auth key used by the fleet deploy runner |
| `DEPLOY_SEAT_SSH_KEY` | Private key for the deploy seat's deploy-hop command |
| `DEPLOY_SEAT_KNOWN_HOSTS` | Pinned deploy seat host key |

To deploy a fleet stack on a new host, add a `host`/`stacks` pair to the fleet
matrix. The host must be one of the inventory hosts the deploy seat accepts.

These deploy secrets are unrelated to the `PORTAINER_URL` and `PORTAINER_API_KEY`
runtime settings described above: those configure ArchView's own
endpoint-management feature and are set in the container's environment, not
here.

## Microservice notes

- **Stateless**: no database, no local session store, no separate frontend. The auto-updater's run history is in memory only; restarting the process clears it. Scale horizontally behind a load balancer with the same `SESSION_SECRET`, but run the auto-updater on only one replica per host.
- **Independent deployments**: each instance has its own OAuth client and allowlist, so one API can serve several sites with different access rules.
- **CORS is explicit**: no wildcard by default. Add each consuming origin to `CORS_ALLOWED_ORIGINS`.
- **Probes**: `/healthz` for liveness (it also probes the configured Docker host and returns `503` with a reason such as `docker: unreachable` when that fails), `/readyz` for readiness (returns `503` when the identity provider cannot be reached).
- **TLS**: terminate TLS at your reverse proxy/ingress and keep `SESSION_COOKIE_SECURE=true`.
- **Docs travel with the binary**: the OpenAPI spec is embedded, so no files or volumes are needed at runtime.

Example request:

```bash
curl -s \
  -H "Authorization: Bearer $TOKEN" \
  "https://archview.example.com/api/architecture?project=travelling-site" | jq .
```

## Development

```bash
make fmt
make vet
make test
go test -race ./...
```

The test suite covers the PKCE/state/nonce login flow, JWT and JWKS validation, client-credentials and introspection auth, allowlists, CORS, security headers, the absence of the old dashboard, and the auto-updater's selection, change decision, dry-run and failure-isolation paths against a fake Docker API.

## Security notes

- Never mount the Docker socket directly into ArchView; use a socket proxy. Keep `POST=0` unless the auto-updater is deliberately enabled for that host, in which case read [Docker permissions](#docker-permissions-privilege-increase): `POST=1` is a privilege increase.
- Keep `AUTH_MODE=none` out of production. The service logs a warning when authentication is disabled.
- Prefer allowlists (`OAUTH_ALLOWED_EMAILS` / `OAUTH_ALLOWED_DOMAINS`) for private APIs.
- Provider endpoints must use HTTPS unless they are loopback addresses; `OAUTH_ALLOW_INSECURE_HTTP` exists for local development.
- Session and OAuth state cookies are signed and verified in constant time; JWT signatures are verified against the provider JWKS with key-rotation support.
- Bearer tokens, client secrets and introspected tokens are never written to responses or logs.

