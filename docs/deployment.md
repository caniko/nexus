# Deploy Nexus

## HTTPS and upstream transport

Terminate public TLS at your ingress. Set `NEXUS_PUBLIC_URL` to the public
HTTPS origin and bind Nexus to loopback. If the ingress and Nexus are on
different hosts, the upstream hop must be **authenticated and encrypted**.
Use TLS to a dedicated upstream reverse proxy on the application host,
require certificate verification against the upstream hostname and trusted
CA, and restrict upstream access to the ingress (prefer mutual TLS). The
upstream proxy alone can forward over loopback to Nexus.

Never use an unencrypted relay, even as a private LAN fallback: this hop
carries session cookies, bearer tokens, and embargoed bundles. Never disable
certificate verification or expose the bare application port on another
interface. Do not log authorization headers, cookies, or upload bodies at
either proxy.

## PostgreSQL

Create the `nexus` role and database; give the role ownership of that database
only.
Run Nexus and its migration unit as the matching unprivileged `nexus` OS user.
Use a local Unix socket and put this `pg_hba.conf` rule before broader rules:

```text
local nexus nexus peer
```

Set `NEXUS_DATABASE_URL=postgresql://nexus@/nexus?host=/run/postgresql`
or use `postgres:///nexus?host=/run/postgresql` with `PGUSER=nexus`. Run
`nexus-server db migrate` before starting `nexus-server serve`. The optional
NixOS module, `services.nexus`, can create the local role and database and
order migration before startup. Keep database backups private and test restores.

The initial schema is for a fresh database. It does not migrate databases
created by pre-release Nexus builds.

## OpenID Connect

Set `NEXUS_OIDC_ISSUER` to the exact discovery issuer, retaining any trailing
slash. Register two clients:

- **Browser:** authorization code with PKCE (S256); set the exact callback to
  `https://nexus.example.org/auth/callback`. Configure the signed reviewer
  group claim and set `NEXUS_REVIEWER_GROUP` to match.
- **Upload:** public device authorization client with the upload scope
  (`reviews:write` by default). Do not grant refresh or offline access.
  Set `NEXUS_WEB_CLIENT_ID` and `NEXUS_UPLOAD_CLIENT_ID` separately.

Keep administrator subjects explicit and limited. For production, use Secure
cookies and do not enable the local insecure-cookie switch.

## systemd credentials

Keep secrets out of the repository and Nix store. Create a stable session key
of at least 32 random bytes. If the browser client is confidential, provide
its secret separately. Load the service credentials at runtime:

```ini
[Service]
User=nexus
Group=nexus
LoadCredential=session_key:/etc/nexus/credentials/session_key
# Only for a confidential browser client:
# LoadCredential=oidc_client_secret:/etc/nexus/credentials/oidc_client_secret
```

The server reads those names from `CREDENTIALS_DIRECTORY` or accepts explicit
paths via `NEXUS_SESSION_KEY_FILE` and `NEXUS_OIDC_CLIENT_SECRET_FILE`. Do not
pass secret values as environment variables or command-line arguments.

## `nexus.toml`

Set `NEXUS_CONFIG=/etc/nexus/nexus.toml` (or pass `serve --config PATH`).
See the [README example](../README.md#configuration) for site metadata,
tracks, authentication, and telemetry. Command-line options override the
corresponding environment variables, which override TOML. Keep database
passwords, OIDC secrets, and tokens out of TOML.

If you omit tracks, the standard build serves `reviews` (DANDI, with
disclosure) and `audits` (manifest and Markdown report). Keep track IDs
stable after publishing: they appear in public, upload, and reviewer URLs.
The reviewer console can mint workload tokens restricted to track IDs,
subject IDs, or both. Subject-restricted tokens cannot upload subjectless
audit bundles. Tokens default to the `nxs_` prefix.

Set `NEXUS_OTLP_ENDPOINT` to the collector's HTTP/protobuf traces URL
(e.g. `https://collector.example.org/v1/traces`). Without an endpoint, Nexus
logs locally. Export requires the default-enabled `otlp` build feature. Use
`RUST_LOG` to control verbosity.

`NEXUS_RATE_LIMIT_RPS` (default 50) and `NEXUS_RATE_LIMIT_BURST` (default 100)
set one request budget per server process. `/healthz` and `/readyz` are exempt.
If clients need separate quotas, configure them at the ingress.

Before opening ingress, verify that `/readyz` succeeds locally and through
HTTPS, login works, and a restricted upload succeeds and remains private.

## Live feeds and peer shipping

Set `kind = "live-feed"` on a track for a public values and developments page.
Writers use `PUT /api/v1/{track}/values` with a `values` array and
`POST /api/v1/{track}/developments` for news or releases. These write routes are
available only on live-feed tracks. They reject unknown fields and default to
public only if `is_public` is omitted. Set
`is_public = false` for private records. Use a new `revision` when
a measurement changes or when re-observing it should renew its expiry.
Audit metric tables appear as `audit.<table-path>` keys, and published review
counts appear under `impact.`.

Read current data at `/api/public/v1/values`. It returns up to three values,
ordered by track and key. Set `limit` to request fewer, and pass the
`after_track` and `after_key` from `next` with the same filters to read the
next page. `next: null` marks the final page.

Batch lookups accept up to three distinct keys, and value history returns up
to three revisions. Read developments at `/api/public/v1/developments` in
pages of up to three, passing `next_seq` back as `since_seq`. The SSE endpoint
`/api/public/v1/stream` accepts comma-separated `tracks` and `keys`. Save
the initial `checkpoint` event ID and subsequent development IDs. Send
the last ID as `Last-Event-ID` when reconnecting to replay developments.
Value notifications carry the then-current value, not a replay. Nexus closes
the stream if value notifications may have been lost or a matching value
stops being public. Refresh your values snapshot after reconnecting.

Live writes are limited to 2 MiB after JSON normalization, including decimal
expansion in PostgreSQL. Older oversized records stay in the database but
are omitted from public reads and shipping. The migration computes this
size guard for existing rows; allow time for PostgreSQL to rewrite the
live values, value history, and developments tables.

On the receiver, provision a managed workload token named `syndb` scoped to
`beloda`, without a subject restriction. The token name must match the peer
ID. Registered peer tokens can ingest federated records but cannot write
local values or developments. Each federated record must declare `is_public`.
Revoke the token before removing its peer registration.
Register the sender's public origin on the receiver:

```toml
[[accepted_peers]]
id = "syndb"
origin = "https://syndb.example.org"
allowed_tracks = ["beloda"]
```

On the sender, point `token_file` to a runtime file readable by Nexus. Put
only the path in settings, not the token. For example:

```toml
[[ship_targets]]
id = "beloda"
remote_url = "https://beloda.example.org"
token_file = "/run/nexus-secrets/beloda-token"
tracks = ["syndb", "signals"]
target_track = "beloda"
```

In NixOS, set `services.nexus.settings.accepted_peers` and
`services.nexus.settings.ship_targets` to lists of the same attribute sets.
When multiple tracks map to one track, Nexus prefixes each key with its
original track ID, such as `syndb.index.rows`. The server polls in the
background; use `nexus-server ship --target beloda` to try immediately using
the same database and config. Shipping does not retract data already delivered
to another instance.

Use a new ship target ID when changing its endpoint, track mapping, or
enabled record types. Stop old ship workers before upgrading: the first
run under the new version replays previously shipped data to bind its
cursor to the configured destination.
Remapping previously delivered developments to another track on the same
receiver is unsupported: the receiver keeps each development ID on its
original track. Changing the ship target ID does not move those records.

## Managed workload tokens

Use `services.nexus.workloadTokens.<name>.tracks` to provision upload
credentials without a reviewer login. If `services.nexus.settings.tracks`
is omitted or empty, use the built-in `audits` and `reviews` tracks.
Leave `subjects` empty for an audit
uploader. Give the consumer access through the `group` option and read the
credential from `services.nexus.workloadTokens.<name>.path`. The default file
mode is `0440`. The file contains a raw bearer token, not the CLI's saved
device-login JSON.

Set `services.nexus.manageWorkloadTokens` on only one host per database.
It defaults to true when that host declares workload tokens; secondary hosts
sharing the database should leave it false with no declarations. Keep it
explicitly true when removing the last declaration so failed retirement
attempts are retried. The authoritative host reconciles at activation and
every six hours, with up to 15 minutes of jitter. By default, one-day
credentials rotate when 12 hours or less remain. Longer-lived credentials
rotate at one third of their lifetime rounded down to whole days
(at least one day and at most seven). Removing a declaration revokes its
credential.

On NixOS, the module initializes `/var/lib/nexus` with mode `0711` only if it
does not already exist. Reconciliation preserves an existing stricter mode
such as `0700`. To let consumer groups reach tokens beneath that directory,
explicitly grant traversal with `chmod 0711 /var/lib/nexus`.

Custom output parents must already exist, be owned by Nexus, and not be
group- or world-writable. Nexus needs read and search (`r-x`, for example with
mode `0750` or `0755`) on every ancestor directory of a custom output path.
Consumer workloads only need search (`--x`) on those directories.

If you move or retire a token outside `/var/lib/nexus`,
keep its former parent in `serviceConfig.ReadWritePaths` on both
`nexus-workload-tokens` and `nexus-workload-tokens-rotate` until the old file
is removed. Prefix the path with `-` so a missing directory does not block
reconciliation for other workloads. If Nexus needed the token's former
`group` for read and search access on a group-restricted ancestor, keep that
group in `serviceConfig.SupplementaryGroups` on both services until the old
file is removed.

Without NixOS, run `nexus-server db migrate` and then
`nexus-server tokens reconcile --spec /etc/nexus/workload-tokens.toml` with
the same `NEXUS_CONFIG`, `NEXUS_DATABASE_URL`, and optional
`NEXUS_UPLOAD_SCOPE` as the server. For example:

```toml
[[tokens]]
name = "audit-ingest"
tracks = ["audits"]
ttl_days = 30
output_path = "/var/lib/nexus/tokens/audit-ingest"
```

Use `tokens = []` (TOML) or `{"tokens":[]}` (JSON) to retire all managed tokens
without touching tokens minted in the reviewer console.

## Static publication

`nexus build --config nexus.toml --store ./store --out ./dist` writes the public
site to a new or empty directory. Publish the whole directory at the root of
`site.public_origin`; links are root-relative. The export omits the reviewer
console and live search controls. If rendering fails, discard the partial
tree. Keep the source stable during export: do not publish or withdraw
records concurrently.

Artifacts are byte-for-byte copies with SHA-256 names. The live server forces
downloads. A static host must do the same without sniffing artifacts as HTML
or SVG. Verify this on the deployed origin before publishing untrusted
artifacts. If the host cannot enforce downloads, use the live server instead.
The static HTML includes a CSP meta tag; only a host response header can
enforce `frame-ancestors`.
