mod device;
#[cfg(feature = "static-export")]
mod export;
mod store;

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use clap::{Args, Parser, Subcommand};
use nexus_core::{NexusConfig, TrackConfig, TrackKind, Upload, parse_json};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Parser)]
#[command(version, about = "Verify, upload, and publish Nexus evidence")]
struct Cli {
    /// Nexus TOML configuration.
    #[arg(long, global = true, env = "NEXUS_CONFIG")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Login {
        #[arg(long, visible_alias = "issuer", env = "NEXUS_OIDC_ISSUER")]
        oidc_issuer: Option<String>,
        #[arg(long, env = "NEXUS_UPLOAD_CLIENT_ID")]
        client_id: Option<String>,
        #[arg(long, env = "NEXUS_UPLOAD_SCOPE")]
        scope: Option<String>,
        #[arg(long)]
        token_file: Option<PathBuf>,
    },
    Whoami(Remote),
    /// Validate a review or audit and its artifact digests offline.
    Verify {
        #[arg(long)]
        track: String,
        path: PathBuf,
    },
    /// Upload a review bundle or review store.
    #[command(visible_alias = "upload-sorrel")]
    UploadReview {
        dir: PathBuf,
        #[arg(long)]
        track: Option<String>,
        /// Do not import local disclosure records.
        #[arg(long)]
        skip_feedback: bool,
        #[command(flatten)]
        remote: Remote,
    },
    /// Upload an audit bundle.
    #[command(visible_alias = "upload-phemus")]
    UploadAudit {
        dir: PathBuf,
        #[arg(long)]
        track: Option<String>,
        #[command(flatten)]
        remote: Remote,
    },
    /// Export a curated local bundle store to a static site.
    #[cfg(feature = "static-export")]
    Build {
        #[arg(long)]
        store: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Args)]
struct Remote {
    #[arg(long, visible_alias = "server", env = "NEXUS_PUBLIC_URL")]
    remote: Option<String>,
    #[arg(long)]
    token_file: Option<PathBuf>,
}

#[derive(Serialize, Deserialize)]
struct SavedToken {
    access_token: String,
    expires_at: Option<i64>,
}

fn token_path(explicit: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        return Ok(path);
    }
    let config = match std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
    {
        Some(p) => p,
        None => PathBuf::from(std::env::var_os("HOME").context("HOME is not set")?).join(".config"),
    };
    Ok(config.join("nexus/token.json"))
}

fn token_string(raw: String) -> Result<String> {
    ensure!(
        !raw.is_empty() && raw.len() <= 16 * 1024 && raw.bytes().all(|b| b.is_ascii_graphic()),
        "invalid bearer token"
    );
    Ok(raw)
}

fn read_token(path: Option<PathBuf>) -> Result<String> {
    if let Some(token) = std::env::var_os("NEXUS_TOKEN") {
        return token_string(
            token
                .into_string()
                .map_err(|_| anyhow::anyhow!("invalid NEXUS_TOKEN"))?,
        );
    }
    let explicit = path.is_some();
    let path = token_path(path)?;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
        .with_context(|| format!("read {} (run nexus login first)", path.display()))?;
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "token file must be a regular file");
    let mode = metadata.permissions().mode() & 0o777;
    if explicit {
        ensure!(
            mode & 0o027 == 0,
            "explicit token file must not allow world access or group writes"
        );
    } else {
        ensure!(mode == 0o600, "default token file must have mode 0600");
    }
    let mut raw = Vec::new();
    file.take(32 * 1024 + 1).read_to_end(&mut raw)?;
    ensure!(raw.len() <= 32 * 1024, "token file is too large");
    if !raw.trim_ascii_start().starts_with(b"{") {
        return token_string(
            std::str::from_utf8(&raw)
                .context("invalid bearer token")?
                .trim_end_matches(['\r', '\n'])
                .to_owned(),
        );
    }
    let token: SavedToken = serde_json::from_value(parse_json(&raw)?)?;
    ensure!(
        token.expires_at.is_none_or(|t| t > nexus_core::now()),
        "token has expired; log in again"
    );
    token_string(token.access_token)
}

fn save_token(path: &Path, token: &SavedToken) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut pending = tempfile::NamedTempFile::new_in(parent)?;
    pending
        .as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    serde_json::to_writer(&mut pending, token)?;
    pending.write_all(b"\n")?;
    pending.as_file().sync_all()?;
    pending.persist(path)?;
    Ok(())
}

fn development() -> bool {
    std::env::var("NEXUS_DEV_ALLOW_HTTP").as_deref() == Ok("1")
}

struct Client {
    http: reqwest::Client,
    origin: url::Url,
    token: String,
}

async fn response_error(route: &str, mut response: reqwest::Response) -> anyhow::Error {
    const LIMIT: usize = 4 * 1024;
    let status = response.status();
    let mut raw = Vec::new();
    while raw.len() < LIMIT {
        let Ok(Some(chunk)) = response.chunk().await else {
            break;
        };
        raw.extend_from_slice(&chunk[..chunk.len().min(LIMIT - raw.len())]);
    }
    let detail = String::from_utf8_lossy(&raw)
        .split(|c: char| c.is_whitespace() || c.is_control())
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let detail = detail[..detail.floor_char_boundary(LIMIT)].trim_end();
    if detail.is_empty() {
        anyhow::anyhow!("{route}: Nexus returned {status}")
    } else {
        anyhow::anyhow!("{route}: Nexus returned {status}: {detail}")
    }
}

impl Client {
    fn new(remote: Remote, config: Option<&NexusConfig>) -> Result<Self> {
        let url = remote
            .remote
            .as_deref()
            .or_else(|| config.map(|cfg| cfg.site.public_origin.as_str()))
            .context("set --remote, NEXUS_PUBLIC_URL, or a Nexus config")?;
        let origin = nexus_core::endpoint(url, development())?;
        ensure!(
            origin.path() == "/" && origin.query().is_none(),
            "Nexus URL must be an origin"
        );
        Ok(Self {
            http: http_client()?,
            origin,
            token: read_token(remote.token_file)?,
        })
    }

    async fn put(&self, route: &str, doc: &Value) -> Result<()> {
        let res = self
            .http
            .put(self.origin.join(route)?)
            .bearer_auth(&self.token)
            .json(doc)
            .send()
            .await?;
        let status = res.status();
        if !matches!(status.as_u16(), 200 | 201) {
            return Err(response_error(route, res).await);
        }
        println!("{status} {route}");
        Ok(())
    }

    async fn whoami(&self) -> Result<()> {
        let route = "/api/v1/whoami";
        let res = self
            .http
            .get(self.origin.join(route)?)
            .bearer_auth(&self.token)
            .send()
            .await?;
        if !res.status().is_success() {
            return Err(response_error(route, res).await);
        }
        let raw = device::bounded(res).await?;
        println!("{}", serde_json::to_string_pretty(&parse_json(&raw)?)?);
        Ok(())
    }
}

fn http_client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(65))
        .build()?)
}

fn wire(key: &str, upload: Upload) -> Value {
    let files: Map<String, Value> = upload
        .files
        .into_iter()
        .map(|(path, data)| (path, Value::String(STANDARD.encode(data))))
        .collect();
    serde_json::json!({key: upload.doc, "files": files})
}

fn reject_live_feed(config: &NexusConfig, id: &str) -> Result<()> {
    ensure!(
        !config
            .tracks
            .iter()
            .any(|track| track.id == id && track.kind == TrackKind::LiveFeed),
        "track {id} is a live-feed track and does not support review, audit, or feedback bundles"
    );
    Ok(())
}

fn select_track<'a>(
    config: Option<&'a NexusConfig>,
    requested: Option<&'a str>,
    audit: bool,
) -> Result<(&'a str, Option<&'a TrackConfig>)> {
    if let Some(config) = config.filter(|cfg| !cfg.tracks.is_empty()) {
        if let Some(id) = requested {
            reject_live_feed(config, id)?;
        }
        let track = config
            .tracks
            .iter()
            .find(|track| {
                track.enabled
                    && match track.kind {
                        TrackKind::Audit => audit,
                        TrackKind::Dandi | TrackKind::SubjectReview => !audit,
                        TrackKind::LiveFeed => false,
                    }
                    && requested.is_none_or(|id| id == track.id)
            })
            .with_context(|| {
                format!(
                    "no enabled {} track matches {}",
                    if audit { "audit" } else { "review" },
                    requested.unwrap_or("the request")
                )
            })?;
        return Ok((&track.id, Some(track)));
    }
    let slug = requested.unwrap_or(if audit { "audits" } else { "reviews" });
    ensure!(
        !slug.is_empty()
            && slug.len() <= 63
            && slug
                .bytes()
                .enumerate()
                .all(|(i, b)| b.is_ascii_lowercase() || b.is_ascii_digit() || (i > 0 && b == b'-')),
        "invalid track slug"
    );
    Ok((slug, None))
}

async fn upload_review(
    client: &Client,
    dir: &Path,
    slug: &str,
    kind: TrackKind,
    skip_feedback: bool,
) -> Result<()> {
    let route = format!("/api/v1/{slug}");
    store::valid_dir(dir)?;
    if store::exists(&dir.join("review.json"))? {
        let bundle = store::review(dir)?;
        return client
            .put(
                &format!("{route}/reviews/{}", bundle.id),
                &wire("review", bundle.upload),
            )
            .await;
    }
    let reviews_dir = dir.join("reviews");
    store::valid_dir(&reviews_dir)?;
    let reviews = store::reviews(&reviews_dir)?;
    if !skip_feedback {
        for file in store::json_files(&dir.join("feedback"))? {
            let (record, _, doc) = store::feedback(&file, kind, nexus_core::now())?;
            client
                .put(&format!("{route}/feedback/{}", record.feedback_id), &doc)
                .await?;
        }
    }
    if kind == TrackKind::Dandi {
        for file in store::json_files(&dir.join("dandisets"))? {
            let metadata = store::metadata(&file)?;
            client
                .put(&format!("{route}/dandisets/{}", metadata.id), &metadata.doc)
                .await?;
        }
    }
    for path in reviews {
        let bundle = path.load()?;
        client
            .put(
                &format!("{route}/reviews/{}", bundle.id),
                &wire("review", bundle.upload),
            )
            .await?;
    }
    Ok(())
}

#[tokio::main]
pub async fn run() -> Result<()> {
    let Cli { config, command } = Cli::parse();
    let config = config
        .as_ref()
        .map(|path| {
            NexusConfig::load_from_path(path).with_context(|| format!("load {}", path.display()))
        })
        .transpose()?;
    match command {
        Command::Login {
            oidc_issuer,
            client_id,
            scope,
            token_file,
        } => {
            let auth = config.map(|cfg| cfg.auth).unwrap_or_default();
            let issuer = oidc_issuer
                .or(auth.oidc_issuer)
                .context("set --oidc-issuer, NEXUS_OIDC_ISSUER, or auth.oidc_issuer")?;
            let client_id = client_id.unwrap_or(auth.upload_client_id);
            let scope = scope.unwrap_or_else(|| format!("openid {}", auth.upload_scope));
            let token = device::login(&issuer, &client_id, &scope, development()).await?;
            let path = token_path(token_file)?;
            save_token(&path, &token)?;
            eprintln!("Saved access token to {}", path.display());
        }
        Command::Whoami(remote) => Client::new(remote, config.as_ref())?.whoami().await?,
        Command::Verify { track, path } => {
            let config = config.context("verify requires --config or NEXUS_CONFIG")?;
            reject_live_feed(&config, &track)?;
            let track = config
                .tracks
                .iter()
                .find(|item| item.id == track && item.enabled)
                .context("unknown or disabled track")?;
            let id = match track.audit_spec() {
                Some(spec) => store::audit(&path, &spec)?.id,
                None => store::review(&path)?.id,
            };
            println!("Verified {} {id}", track.id);
        }
        Command::UploadReview {
            dir,
            track,
            skip_feedback,
            remote,
        } => {
            let (slug, track) = select_track(config.as_ref(), track.as_deref(), false)?;
            let client = Client::new(remote, config.as_ref())?;
            upload_review(
                &client,
                &dir,
                slug,
                track.map_or(TrackKind::Dandi, |t| t.kind),
                skip_feedback,
            )
            .await?;
        }
        Command::UploadAudit { dir, track, remote } => {
            let (slug, track) = select_track(config.as_ref(), track.as_deref(), true)?;
            let spec = track.and_then(TrackConfig::audit_spec).unwrap_or_default();
            let bundle = store::audit(&dir, &spec)?;
            Client::new(remote, config.as_ref())?
                .put(
                    &format!("/api/v1/{slug}/bundles/{}", bundle.id),
                    &wire("manifest", bundle.upload),
                )
                .await?;
        }
        #[cfg(feature = "static-export")]
        Command::Build { store, out } => {
            let config = config.context("build requires --config or NEXUS_CONFIG")?;
            export::build(config, &store, &out).await?;
        }
    }
    Ok(())
}
