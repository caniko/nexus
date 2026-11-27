# Nexus

<!-- simit:badges:start -->

[![CI](https://img.shields.io/badge/CI-managed-2088ff)](.github/workflows/ci.yaml)

<!-- simit:badges:end -->

Nexus publishes scientific reviews, audits, and the evidence behind them.
The dynamic server accepts private uploads and gives reviewers control over
publication. The CLI can publish a curated local store as a static site with
no server or client-side JavaScript.

The core is split into modular bricks: shared review types, the DANDI/Sorrel
wire contract, configurable audits, and coordinated disclosure. Audit bundles
verify the canonical manifest and each artifact with SHA-256. The canonical
manifest is the envelope, not a self-hashed artifact. Uploads are private by
default; posting a disclosure record does not contact anyone or publish it.

## Configuration

The server reads `nexus.toml` and accepts environment overrides for deployment.
See [deployment](docs/deployment.md) for static hosting requirements.

```toml
[site]
title = "Research Quality Nexus"
org_name = "Example Research Lab"
org_url = "https://example.org"
public_origin = "https://nexus.example.org"
token_prefix = "nxs_"

[auth]
oidc_issuer = "https://id.example.org/"
web_client_id = "nexus-web"
upload_client_id = "nexus-upload"
reviewer_group = "nexus-reviewers"

[[tracks]]
id = "reviews"
kind = "dandi"
title = "DANDI reviews"
short_title = "Reviews"
description = "Dataset reviews and their evidence."
disclosure = true

[[tracks]]
id = "quality-audit"
kind = "audit"
title = "Quality audit"
short_title = "Audit"
description = "Checks and evidence for each release."
project_url = "https://example.org/research"
enabled = true
required_files = ["evidence/method.md"]
optional_kinds = ["other"]
metric_tables = ["tables/quality.csv", "tables/summary.json"]
```

Audit tracks always require the v1 `manifest.json` envelope, `report.md`, and
every configured metric table. Use `report_md`, `metrics_csv`, and
`metrics_json` for those artifact kinds. Additional optional attachments must
use a kind allowed by the track.

## CLI

Both `nexus` and `nexus-upload` accept the same commands:

```sh
nexus login --config nexus.toml
nexus whoami --config nexus.toml
nexus verify --config nexus.toml --track quality-audit ./audit-bundle
nexus upload-review --config nexus.toml --track reviews ./review-bundle
nexus upload-audit --config nexus.toml --track quality-audit ./audit-bundle
nexus build --config nexus.toml --store ./public-bundles --out ./site
```

Use `NEXUS_CONFIG` instead of `--config` if you use the same file regularly.
For remote commands, `--remote` overrides `NEXUS_PUBLIC_URL` and
`site.public_origin`. For `login`, `--oidc-issuer`, `--client-id`, and `--scope`
override their corresponding environment variables (`NEXUS_OIDC_ISSUER`,
`NEXUS_UPLOAD_CLIENT_ID`, `NEXUS_UPLOAD_SCOPE`) and TOML settings. By default
the device flow requests `openid` plus `auth.upload_scope`. The token is
saved to `$XDG_CONFIG_HOME/nexus/token.json`, or `~/.config/nexus/token.json`
if `XDG_CONFIG_HOME` is unset. Use `--token-file` to choose another file.

`verify` checks the canonical manifest and all artifact SHA-256 digests
against a configured track without contacting the server. Uploads default to
the first enabled track of the appropriate kind, or `reviews` and `audits`
when the config does not define tracks. `upload-review` accepts either a
single bundle or a track store (the `reviews`, `dandisets`, and `feedback`
directories below). It uploads predecessors before their replacements;
pass `--skip-feedback` to omit feedback records. The older `upload-sorrel`
and `upload-phemus` spellings remain available.

### Static export store

Keep a separate store containing only evidence approved for public release:

```text
public-bundles/
  reviews/                              # DANDI track ID from nexus.toml
    dandisets/000123.json               # optional Dandiset metadata
    reviews/run-1/review.json           # canonical manifest and its artifacts
    reviews/run-1/report.md
    feedback/contact-1.json             # optional; track must enable disclosure
  quality-audit/                        # audit track ID from nexus.toml
    bundles/release-1/manifest.json     # canonical manifest and its artifacts
    bundles/release-1/report.md
```

The CLI also accepts `reviews/<dandiset_id>/<review_sha256>/` inside a review
track. Keep each manifest's artifacts next to it at their declared paths.
`build` publishes every validated bundle in enabled tracks. It does not
override active disclosure holds: a held review aborts the build before
rendering. Do not copy private or embargoed material into the export store.

Choose a new or empty output directory. With `site.cname` set, the export
includes a `CNAME` file. The `static-export` Cargo feature is enabled by
default. See [static hosting requirements](docs/deployment.md#static-publication)
before publishing the output.

## Development and deployment

Use `nix develop` or a Rust 2024 toolchain with a C linker. See
[CONTRIBUTING.md](CONTRIBUTING.md) for checks and the
[deployment guide](docs/deployment.md) for HTTPS, PostgreSQL, and OIDC setup.
The server binary is `nexus-server`; the CLI is `nexus` or `nexus-upload`.

Source: [caniko/nexus](https://github.com/caniko/nexus).
Licensed under [EUPL-1.2](LICENSE).
