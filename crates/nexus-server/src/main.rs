use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand};
use nexus_core::NexusConfig;
use nexus_server::{
    auth::{Auth, AuthConfig},
    db::{
        MemoryStore, NexusStore, PgStore, PilotDeliverableInput, PilotMatchKind, PilotStore,
        PilotWorkspaceInput,
    },
    federation::{client as ship_client, ship_once},
    highlights::{HighlightsCache, HighlightsSinkConfig, clear_best_effort_sinks},
    web::{App, RateLimit, router},
};
use std::{
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    io::ErrorKind,
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::net::TcpListener;
use tracing_subscriber::{EnvFilter, prelude::*};
use url::Url;

const DEFAULT_LISTEN: &str = "127.0.0.1:8780";

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Serve(Box<ServeArgs>),
    /// Send pending public values and developments once.
    Ship {
        #[arg(long, env = "NEXUS_CONFIG")]
        config: Option<PathBuf>,
        #[arg(long, env = "NEXUS_DATABASE_URL", hide_env_values = true)]
        database_url: String,
        #[arg(long, env = "NEXUS_PUBLIC_URL")]
        public_url: Option<Url>,
        #[arg(long)]
        target: Option<String>,
    },
    Db {
        #[command(subcommand)]
        command: DbCommand,
    },
    #[cfg(unix)]
    Tokens {
        #[command(subcommand)]
        command: TokensCommand,
    },
    /// Provision and inspect private Phemus pilot workspaces.
    Pilots {
        #[command(subcommand)]
        command: PilotsCommand,
    },
}

#[derive(Args)]
struct ServeArgs {
    #[arg(long, env = "NEXUS_CONFIG")]
    config: Option<PathBuf>,
    #[arg(
        long,
        env = "NEXUS_DATABASE_URL",
        hide_env_values = true,
        conflicts_with = "memory"
    )]
    database_url: Option<String>,
    #[arg(long)]
    memory: bool,
    #[arg(
        long,
        env = "NEXUS_LISTEN",
        default_value = DEFAULT_LISTEN,
        value_parser = parse_listen
    )]
    listen: SocketAddr,
    #[arg(long, env = "NEXUS_OIDC_ISSUER")]
    issuer: Option<String>,
    #[arg(long, env = "NEXUS_WEB_CLIENT_ID")]
    web_client_id: Option<String>,
    #[arg(long, env = "NEXUS_WEB_SCOPES")]
    web_scopes: Option<String>,
    #[arg(long, env = "NEXUS_UPLOAD_CLIENT_ID")]
    upload_client_id: Option<String>,
    #[arg(long, env = "NEXUS_UPLOAD_SCOPE")]
    upload_scope: Option<String>,
    #[arg(long, env = "NEXUS_PUBLIC_URL")]
    public_url: Option<Url>,
    #[arg(long, env = "NEXUS_REVIEWER_GROUP")]
    reviewer_group: Option<String>,
    #[arg(long, env = "NEXUS_PILOT_GROUP")]
    pilot_group: Option<String>,
    #[arg(long, env = "NEXUS_PILOT_BASE_GROUP")]
    pilot_base_group: Option<String>,
    #[arg(long, env = "NEXUS_ADMIN_SUBJECTS", value_delimiter = ',')]
    admin_subjects: Option<Vec<String>>,
    #[arg(long, env = "NEXUS_OTLP_ENDPOINT")]
    otlp_endpoint: Option<String>,
    #[arg(long, env = "NEXUS_RATE_LIMIT_RPS", default_value_t = 50)]
    rate_limit_rps: u32,
    #[arg(long, env = "NEXUS_RATE_LIMIT_BURST", default_value_t = 100)]
    rate_limit_burst: u32,
    #[arg(long, env = "NEXUS_SESSION_KEY_FILE")]
    session_key_file: Option<PathBuf>,
    #[arg(long, env = "NEXUS_OIDC_CLIENT_SECRET_FILE")]
    oidc_client_secret_file: Option<PathBuf>,
    #[arg(long, env = "NEXUS_PUBLIC_SNAPSHOT_DIR")]
    public_snapshot_dir: Option<PathBuf>,
    #[arg(long, env = "NEXUS_PUBLIC_SNAPSHOT_S3_URL", hide_env_values = true)]
    public_snapshot_s3_url: Option<String>,
    #[arg(
        long,
        env = "NEXUS_PUBLIC_SNAPSHOT_S3_ACCESS_KEY_ID",
        hide_env_values = true
    )]
    public_snapshot_s3_access_key_id: Option<String>,
    #[arg(
        long,
        env = "NEXUS_PUBLIC_SNAPSHOT_S3_SECRET_ACCESS_KEY",
        hide_env_values = true
    )]
    public_snapshot_s3_secret_access_key: Option<String>,
    #[arg(long, env = "NEXUS_PUBLIC_SNAPSHOT_S3_REGION")]
    public_snapshot_s3_region: Option<String>,
    #[arg(long, env = "NEXUS_NATS_URL", hide_env_values = true)]
    nats_url: Option<String>,
}

impl ServeArgs {
    fn merge_config(&self, mut config: NexusConfig) -> Result<NexusConfig> {
        if let Some(url) = &self.public_url {
            config.site.public_origin = url.to_string();
        }
        config.auth.oidc_issuer = self.issuer.clone().or(config.auth.oidc_issuer);
        config.auth.web_client_id = self
            .web_client_id
            .clone()
            .unwrap_or(config.auth.web_client_id);
        config.auth.web_scopes = self.web_scopes.clone().unwrap_or(config.auth.web_scopes);
        config.auth.upload_client_id = self
            .upload_client_id
            .clone()
            .unwrap_or(config.auth.upload_client_id);
        config.auth.upload_scope = self
            .upload_scope
            .clone()
            .unwrap_or(config.auth.upload_scope);
        config.auth.reviewer_group = self
            .reviewer_group
            .clone()
            .unwrap_or(config.auth.reviewer_group);
        config.auth.pilot_group = self.pilot_group.clone().unwrap_or(config.auth.pilot_group);
        config.auth.pilot_base_group = self
            .pilot_base_group
            .clone()
            .unwrap_or(config.auth.pilot_base_group);
        if let Some(subjects) = &self.admin_subjects {
            config.auth.admin_subjects = if subjects.as_slice() == [""] {
                vec![]
            } else {
                subjects.clone()
            };
        }
        config.telemetry.otlp_endpoint = self
            .otlp_endpoint
            .clone()
            .or(config.telemetry.otlp_endpoint);
        config.validate()?;
        Ok(config)
    }
}

fn parse_listen(value: &str) -> std::result::Result<SocketAddr, std::net::AddrParseError> {
    if value.is_empty() {
        DEFAULT_LISTEN.parse()
    } else {
        value.parse()
    }
}

fn cleanup_env_listen(env_listen: Option<&OsStr>) -> Option<SocketAddr> {
    parse_listen(env_listen.unwrap_or(OsStr::new(DEFAULT_LISTEN)).to_str()?).ok()
}

#[cfg(test)]
#[test]
fn cleanup_empty_env_listen_uses_default() {
    assert_eq!(
        cleanup_env_listen(Some(OsStr::new(""))),
        Some(DEFAULT_LISTEN.parse().unwrap())
    );
    let Command::Serve(args) = Cli::try_parse_from(["nexus-server", "serve", "--listen", ""])
        .unwrap()
        .command
    else {
        unreachable!()
    };
    assert_eq!(args.listen, DEFAULT_LISTEN.parse().unwrap());
}

fn serve_cleanup_addrs(listen: SocketAddr, env_listen: Option<&OsStr>) -> Vec<SocketAddr> {
    std::iter::once(listen)
        .chain(cleanup_env_listen(env_listen).filter(|&addr| addr != listen))
        .collect()
}

fn raw_listen_addrs(args: &[OsString], env_listen: Option<&OsStr>) -> Vec<SocketAddr> {
    let mut seen = BTreeSet::new();
    let mut listen: Vec<SocketAddr> = args
        .iter()
        .enumerate()
        .filter_map(|(i, arg)| match arg.to_str()? {
            "--listen" => args.get(i + 1)?.to_str(),
            arg => arg.strip_prefix("--listen="),
        })
        .filter_map(|addr| parse_listen(addr).ok())
        .chain(cleanup_env_listen(env_listen))
        .filter(|addr| seen.insert(*addr))
        .collect();
    if listen.is_empty() {
        listen.push(
            DEFAULT_LISTEN
                .parse()
                .expect("valid default listen address"),
        );
    }
    listen
}

fn raw_serve_sinks() -> Option<(Vec<SocketAddr>, HighlightsSinkConfig)> {
    let mut args = std::env::args_os().skip(1);
    if args.next()?.as_os_str() != "serve" {
        return None;
    }
    let args: Vec<_> = args.take_while(|arg| arg != "--").collect();
    if args
        .iter()
        .any(|arg| matches!(arg.to_str(), Some("--help" | "-h" | "--version" | "-V")))
    {
        return None;
    }

    let flag_value = |flag: &str| {
        for (i, arg) in args.iter().enumerate().rev() {
            let bytes = arg.as_encoded_bytes();
            let Some(suffix) = bytes.strip_prefix(flag.as_bytes()) else {
                continue;
            };
            if let Some(value) = suffix.strip_prefix(b"=") {
                // SAFETY: the value is a substring of an OsStr split after ASCII '='.
                return Some(unsafe { OsStr::from_encoded_bytes_unchecked(value) }.to_owned());
            }
            if suffix.is_empty() {
                return Some(
                    args.get(i + 1)
                        .filter(|arg| *arg == "-" || !arg.as_encoded_bytes().starts_with(b"-"))
                        .cloned()
                        .unwrap_or_default(),
                );
            }
        }
        None
    };
    let value = |flag, env| flag_value(flag).or_else(|| std::env::var_os(env));
    let string = |flag, env| value(flag, env).map(|arg| arg.into_string().unwrap_or_default());
    let listen = raw_listen_addrs(&args, std::env::var_os("NEXUS_LISTEN").as_deref());
    let sinks = HighlightsSinkConfig {
        directory: value("--public-snapshot-dir", "NEXUS_PUBLIC_SNAPSHOT_DIR")
            .filter(|dir| !dir.is_empty())
            .map(PathBuf::from),
        s3_url: string("--public-snapshot-s3-url", "NEXUS_PUBLIC_SNAPSHOT_S3_URL"),
        s3_access_key_id: string(
            "--public-snapshot-s3-access-key-id",
            "NEXUS_PUBLIC_SNAPSHOT_S3_ACCESS_KEY_ID",
        ),
        s3_secret_access_key: string(
            "--public-snapshot-s3-secret-access-key",
            "NEXUS_PUBLIC_SNAPSHOT_S3_SECRET_ACCESS_KEY",
        ),
        s3_region: string(
            "--public-snapshot-s3-region",
            "NEXUS_PUBLIC_SNAPSHOT_S3_REGION",
        ),
        nats_url: string("--nats-url", "NEXUS_NATS_URL"),
    };
    Some((listen, sinks))
}

async fn guard_cleanup_listeners(
    mut addrs: Vec<SocketAddr>,
    bound: Option<&std::net::TcpListener>,
) -> Option<Vec<(SocketAddr, TcpListener)>> {
    // A new ephemeral bind cannot establish ownership of shared snapshots.
    if addrs.iter().any(|addr| addr.port() == 0) {
        return None;
    }
    if let Some(listener) = bound
        && let Ok(bound) = listener.local_addr()
    {
        addrs.retain(|&addr| {
            bound != addr && !wildcard_covers(bound, addr, || listener_is_dual_stack(listener))
        });
    }
    addrs.sort_by_key(|addr| {
        if addr.ip().is_unspecified() {
            u8::from(addr.is_ipv4())
        } else {
            2
        }
    });
    // Drop each probe before the next bind so overlapping addresses cannot mask a live listener.
    for &addr in &addrs {
        TcpListener::bind(addr).await.ok()?;
    }

    let mut probes = Vec::<(SocketAddr, TcpListener)>::with_capacity(addrs.len());
    for addr in addrs {
        match TcpListener::bind(addr).await {
            Ok(listener) => probes.push((addr, listener)),
            Err(error)
                if error.kind() == ErrorKind::AddrInUse
                    && probes.iter().any(|(bound, listener)| {
                        wildcard_covers(*bound, addr, || listener_is_dual_stack(listener))
                    }) => {}
            Err(_) => return None,
        }
    }
    Some(probes)
}

fn wildcard_covers(
    bound: SocketAddr,
    addr: SocketAddr,
    is_dual_stack: impl FnOnce() -> bool,
) -> bool {
    bound.ip().is_unspecified()
        && bound.port() == addr.port()
        && (bound.is_ipv4() == addr.is_ipv4() || (bound.is_ipv6() && is_dual_stack()))
}

#[cfg(test)]
#[tokio::test]
async fn unclaimable_address_prevents_cleanup() {
    // A link-local address needs an interface scope even with nonlocal binds enabled.
    let addr: SocketAddr = "[fe80::1]:8780".parse().unwrap();
    assert_ne!(
        TcpListener::bind(addr).await.unwrap_err().kind(),
        ErrorKind::AddrInUse
    );
    assert!(guard_cleanup_listeners(vec![addr], None).await.is_none());
}

#[cfg(test)]
#[tokio::test]
async fn ipv4_wildcard_does_not_cover_ipv6_loopback() {
    let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let bound = listener.local_addr().unwrap();
    let ipv4 = SocketAddr::from((Ipv4Addr::LOCALHOST, bound.port()));
    let ipv6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, bound.port()));
    assert!(wildcard_covers(bound, ipv4, || false));
    assert!(!wildcard_covers(bound, ipv6, || false));
}

#[cfg(unix)]
fn listener_is_dual_stack(listener: &impl std::os::fd::AsRawFd) -> bool {
    let mut only_v6: libc::c_int = 1;
    let mut len = std::mem::size_of_val(&only_v6) as libc::socklen_t;
    // SAFETY: The listener owns the fd and both writable arguments match getsockopt's types.
    let result = unsafe {
        libc::getsockopt(
            listener.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_V6ONLY,
            std::ptr::from_mut(&mut only_v6).cast(),
            &mut len,
        )
    };
    result == 0 && len as usize == std::mem::size_of_val(&only_v6) && only_v6 == 0
}

#[cfg(not(unix))]
fn listener_is_dual_stack<T>(_: &T) -> bool {
    false
}

#[derive(Subcommand)]
enum DbCommand {
    Migrate {
        #[arg(long, env = "NEXUS_DATABASE_URL", hide_env_values = true)]
        database_url: String,
    },
}

#[cfg(unix)]
#[derive(Subcommand)]
enum TokensCommand {
    Reconcile {
        #[arg(long)]
        spec: PathBuf,
        #[arg(long, env = "NEXUS_CONFIG")]
        config: Option<PathBuf>,
        #[arg(long, env = "NEXUS_DATABASE_URL", hide_env_values = true)]
        database_url: String,
        #[arg(long, env = "NEXUS_UPLOAD_SCOPE")]
        upload_scope: Option<String>,
    },
}

#[derive(Subcommand)]
enum PilotsCommand {
    /// Create or update a scoped pilot workspace.
    Upsert {
        #[arg(long, env = "NEXUS_DATABASE_URL", hide_env_values = true)]
        database_url: String,
        #[arg(long)]
        slug: String,
        #[arg(long)]
        title: String,
        #[arg(long)]
        organization: String,
        #[arg(long, default_value = "provisioned")]
        status: String,
        #[arg(long, default_value = "")]
        onboarding_summary: String,
        #[arg(long, default_value = "")]
        scope_notes: String,
    },
    /// Bind an OIDC subject or verified email to a pilot workspace.
    Bind {
        #[arg(long, env = "NEXUS_DATABASE_URL", hide_env_values = true)]
        database_url: String,
        #[arg(long)]
        slug: String,
        #[arg(long, conflicts_with = "email")]
        subject: Option<String>,
        #[arg(long, conflicts_with = "subject")]
        email: Option<String>,
        #[arg(long, default_value = "pilot")]
        role_label: String,
    },
    /// Remove an OIDC subject or verified email binding from a pilot workspace.
    Unbind {
        #[arg(long, env = "NEXUS_DATABASE_URL", hide_env_values = true)]
        database_url: String,
        #[arg(long)]
        slug: String,
        #[arg(long, conflicts_with = "email")]
        subject: Option<String>,
        #[arg(long, conflicts_with = "subject")]
        email: Option<String>,
    },
    /// Attach or replace a private deliverable file in a pilot workspace.
    Attach {
        #[arg(long, env = "NEXUS_DATABASE_URL", hide_env_values = true)]
        database_url: String,
        #[arg(long)]
        slug: String,
        #[arg(long)]
        id: String,
        #[arg(long)]
        title: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        filename: Option<String>,
        #[arg(long, default_value = "")]
        content_type: String,
        #[arg(long, default_value = "")]
        summary: String,
    },
    /// Delete a deliverable from a pilot workspace.
    DeleteDeliverable {
        #[arg(long, env = "NEXUS_DATABASE_URL", hide_env_values = true)]
        database_url: String,
        #[arg(long)]
        slug: String,
        #[arg(long)]
        id: String,
    },
    /// List all provisioned pilot workspaces, bindings, and deliverables.
    List {
        #[arg(long, env = "NEXUS_DATABASE_URL", hide_env_values = true)]
        database_url: String,
    },
}

fn credential(path: Option<PathBuf>, name: &str) -> Result<Option<Vec<u8>>> {
    if let Some(path) = path {
        return Ok(Some(
            std::fs::read(path).with_context(|| format!("read {name} credential"))?,
        ));
    }
    let Some(dir) = std::env::var_os("CREDENTIALS_DIRECTORY") else {
        return Ok(None);
    };
    match std::fs::read(PathBuf::from(dir).join(name)) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("read {name} credential")),
    }
}

fn init_tracing(endpoint: Option<&str>) -> Result<impl FnOnce() + use<>> {
    let subscriber = tracing_subscriber::registry()
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with(tracing_subscriber::fmt::layer());
    #[cfg(feature = "otlp")]
    {
        use opentelemetry::trace::TracerProvider;
        use opentelemetry_otlp::WithExportConfig;
        use opentelemetry_sdk::{Resource, trace::SdkTracerProvider};

        let provider = endpoint
            .map(|endpoint| -> Result<_> {
                let exporter = opentelemetry_otlp::SpanExporter::builder()
                    .with_http()
                    .with_endpoint(endpoint)
                    .build()?;
                Ok(SdkTracerProvider::builder()
                    .with_resource(
                        Resource::builder()
                            .with_service_name("nexus-server")
                            .build(),
                    )
                    .with_batch_exporter(exporter)
                    .build())
            })
            .transpose()?;
        let layer = provider
            .as_ref()
            .map(|p| tracing_opentelemetry::layer().with_tracer(p.tracer("nexus-server")));
        subscriber.with(layer).try_init()?;
        Ok(move || {
            if let Some(provider) = provider
                && let Err(err) = provider.shutdown()
            {
                tracing::warn!(error = ?err, "failed to flush OTLP spans");
            }
        })
    }
    #[cfg(not(feature = "otlp"))]
    {
        ensure!(endpoint.is_none(), "OTLP requires the otlp build feature");
        subscriber.try_init()?;
        Ok(|| {})
    }
}

fn main() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let mut listen_guard = None;
    let result = runtime.block_on(run(&mut listen_guard));
    // A directory sink may still be blocked in filesystem I/O after its worker is aborted.
    runtime.shutdown_timeout(Duration::from_secs(1));
    result
}

async fn run(listen_guard: &mut Option<std::net::TcpListener>) -> Result<()> {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            if err.use_stderr()
                && let Some((listen, config)) = raw_serve_sinks()
                && let Some(_probes) = guard_cleanup_listeners(listen, None).await
            {
                clear_best_effort_sinks(config).await;
                err.exit();
            }
            err.exit();
        }
    };
    match cli.command {
        Command::Ship {
            config,
            database_url,
            public_url,
            target,
        } => {
            let mut config = config
                .map(NexusConfig::load_from_path)
                .transpose()?
                .unwrap_or_default();
            if let Some(url) = public_url {
                config.site.public_origin = url.to_string();
            }
            let store = Arc::new(PgStore::connect(&database_url).await?);
            let app = App::new_static(store.clone(), config)?;
            let config = app.config();
            let origin = Url::parse(&config.site.public_origin)?
                .origin()
                .ascii_serialization();
            let targets = config
                .ship_targets
                .iter()
                .filter(|t| target.as_ref().is_none_or(|id| id == &t.id));
            ensure!(
                target.is_none() || targets.clone().next().is_some(),
                "unknown shipping target"
            );
            app.initialize_live().await?;
            let client = ship_client()?;
            let live = store.live().context("live storage unavailable")?;
            let mut failure = None;
            for target in targets {
                if let Err(error) = ship_once(live, &client, &origin, target, true).await {
                    eprintln!("{}: {error:#}", target.id);
                    failure.get_or_insert(error);
                }
            }
            if let Some(error) = failure {
                return Err(error);
            }
        }
        Command::Db {
            command: DbCommand::Migrate { database_url },
        } => {
            PgStore::connect(&database_url).await?.migrate().await?;
        }
        #[cfg(unix)]
        Command::Tokens {
            command:
                TokensCommand::Reconcile {
                    spec,
                    config,
                    database_url,
                    upload_scope,
                },
        } => {
            use nexus_server::reconcile::{ReconcileSpec, reconcile};

            let flush_tracing = init_tracing(None)?;
            let mut config = config
                .as_ref()
                .map(NexusConfig::load_from_path)
                .transpose()?
                .unwrap_or_default();
            if let Some(scope) = upload_scope {
                config.auth.upload_scope = scope;
            }
            let spec = ReconcileSpec::load(spec)?;
            let store = PgStore::connect(&database_url).await?;
            let summary = reconcile(&store, &config, &spec).await?;
            tracing::info!(
                minted = summary.minted,
                kept = summary.kept,
                revoked = summary.revoked,
                "reconciled workload tokens"
            );
            flush_tracing();
        }
        Command::Pilots { command } => match command {
            PilotsCommand::Upsert {
                database_url,
                slug,
                title,
                organization,
                status,
                onboarding_summary,
                scope_notes,
            } => {
                let store = PgStore::connect(&database_url).await?;
                let ws = store
                    .upsert_workspace(
                        None,
                        PilotWorkspaceInput {
                            slug,
                            title,
                            organization,
                            status,
                            onboarding_summary,
                            scope_notes,
                        },
                        nexus_core::now(),
                    )
                    .await?;
                println!(
                    "workspace {} ({}) status={}",
                    ws.slug, ws.organization, ws.status
                );
            }
            PilotsCommand::Bind {
                database_url,
                slug,
                subject,
                email,
                role_label,
            } => {
                let (kind, value) = match (subject, email) {
                    (Some(sub), None) => (PilotMatchKind::Subject, sub),
                    (None, Some(addr)) => (PilotMatchKind::Email, addr),
                    _ => anyhow::bail!("pass exactly one of --subject or --email"),
                };
                let store = PgStore::connect(&database_url).await?;
                let member = store
                    .bind_member(None, &slug, kind, &value, &role_label, nexus_core::now())
                    .await?;
                println!(
                    "bound {}:{} to {}",
                    member.match_kind.as_str(),
                    member.match_value,
                    member.workspace_slug
                );
            }
            PilotsCommand::Unbind {
                database_url,
                slug,
                subject,
                email,
            } => {
                let (kind, value) = match (subject, email) {
                    (Some(sub), None) => (PilotMatchKind::Subject, sub),
                    (None, Some(addr)) => (PilotMatchKind::Email, addr),
                    _ => anyhow::bail!("pass exactly one of --subject or --email"),
                };
                let store = PgStore::connect(&database_url).await?;
                let removed = store.unbind_member(None, &slug, kind, &value).await?;
                println!(
                    "{} {}:{} on {}",
                    if removed { "unbound" } else { "not found" },
                    kind.as_str(),
                    value,
                    slug
                );
            }
            PilotsCommand::Attach {
                database_url,
                slug,
                id,
                title,
                file,
                filename,
                content_type,
                summary,
            } => {
                let data = std::fs::read(&file)
                    .with_context(|| format!("read deliverable {}", file.display()))?;
                let filename = match filename {
                    Some(name) => name,
                    None => file
                        .file_name()
                        .and_then(|s| s.to_str())
                        .context("deliverable file has no valid UTF-8 filename")?
                        .to_owned(),
                };
                let store = PgStore::connect(&database_url).await?;
                let meta = store
                    .put_deliverable(
                        None,
                        PilotDeliverableInput {
                            workspace_slug: slug,
                            id,
                            title,
                            summary,
                            filename,
                            content_type,
                            data,
                        },
                        nexus_core::now(),
                    )
                    .await?;
                println!(
                    "attached {}/{} ({} bytes, sha256={})",
                    meta.workspace_slug, meta.id, meta.size_bytes, meta.sha256
                );
            }
            PilotsCommand::DeleteDeliverable {
                database_url,
                slug,
                id,
            } => {
                let store = PgStore::connect(&database_url).await?;
                let deleted = store.delete_deliverable(None, &slug, &id).await?;
                println!(
                    "{} {}/{}",
                    if deleted { "deleted" } else { "not found" },
                    slug,
                    id
                );
            }
            PilotsCommand::List { database_url } => {
                let store = PgStore::connect(&database_url).await?;
                for ws in store.list_all_workspaces().await? {
                    let members = store.list_memberships(&ws.slug).await?;
                    let deliverables = store.list_deliverables(&ws.slug).await?;
                    println!(
                        "{}\t{}\t{}\tmembers={}\tdeliverables={}",
                        ws.slug,
                        ws.status,
                        ws.organization,
                        members.len(),
                        deliverables.len()
                    );
                }
            }
        },
        Command::Serve(mut args) => {
            let cleanup_addrs =
                serve_cleanup_addrs(args.listen, std::env::var_os("NEXUS_LISTEN").as_deref());
            let sink_config = HighlightsSinkConfig {
                directory: args.public_snapshot_dir.take(),
                s3_url: args.public_snapshot_s3_url.take(),
                s3_access_key_id: args.public_snapshot_s3_access_key_id.take(),
                s3_secret_access_key: args.public_snapshot_s3_secret_access_key.take(),
                s3_region: args.public_snapshot_s3_region.take(),
                nats_url: args.nats_url.take(),
            };
            // Claim the address before any startup failure can clear shared snapshots.
            let listener = TcpListener::bind(args.listen).await?;
            // Keep the original bound through shutdown, even if cloning it fails.
            let listener = match listener.into_std().and_then(|listener| {
                let clone = listener.try_clone();
                *listen_guard = Some(listener);
                TcpListener::from_std(clone?)
            }) {
                Ok(listener) => listener,
                Err(error) => {
                    if let Some(_probes) =
                        guard_cleanup_listeners(cleanup_addrs, listen_guard.as_ref()).await
                    {
                        clear_best_effort_sinks(sink_config).await;
                    }
                    return Err(error.into());
                }
            };
            let highlights = match HighlightsCache::configured(sink_config.clone()) {
                Ok(cache) => Arc::new(cache),
                Err(err) => {
                    if let Some(_probes) =
                        guard_cleanup_listeners(cleanup_addrs, listen_guard.as_ref()).await
                    {
                        clear_best_effort_sinks(sink_config).await;
                    }
                    return Err(err);
                }
            };
            let mut flush_tracing = None;
            let startup = async {
                let config = args.merge_config(
                    args.config
                        .as_ref()
                        .map(NexusConfig::load_from_path)
                        .transpose()?
                        .unwrap_or_default(),
                )?;
                let ServeArgs {
                    database_url,
                    memory,
                    listen,
                    rate_limit_rps,
                    rate_limit_burst,
                    session_key_file,
                    oidc_client_secret_file,
                    ..
                } = *args;
                let rate_limit = RateLimit::new(rate_limit_rps, rate_limit_burst)
                    .context("rate limit requires 1–1,000,000,000 RPS and a positive burst")?;
                flush_tracing = Some(init_tracing(config.telemetry.otlp_endpoint.as_deref())?);
                let public_url = Url::parse(&config.site.public_origin)?;
                let insecure = std::env::var("NEXUS_DEV_INSECURE_COOKIES").as_deref() == Ok("1");
                ensure!(
                    !insecure || listen.ip() == Ipv4Addr::LOCALHOST,
                    "insecure cookies require a 127.0.0.1 listener"
                );
                ensure!(
                    public_url.path() == "/"
                        && public_url.query().is_none()
                        && public_url.fragment().is_none(),
                    "public URL must be an origin, without a path, query or fragment"
                );
                nexus_core::endpoint(public_url.as_str(), insecure)?;
                let store: Arc<dyn NexusStore> = if memory {
                    ensure!(
                        listen.ip() == Ipv4Addr::LOCALHOST,
                        "MemoryStore requires a 127.0.0.1 listener"
                    );
                    Arc::new(MemoryStore::default())
                } else {
                    let url = database_url
                        .context("set NEXUS_DATABASE_URL or pass --memory for local development")?;
                    Arc::new(PgStore::connect(&url).await?)
                };
                let session_key = credential(session_key_file, "session_key")?
                    .context("session_key credential is required")?;
                let secret = credential(oidc_client_secret_file, "oidc_client_secret")?
                    .map(String::from_utf8)
                    .transpose()?
                    .map(|s| s.trim_end_matches(['\r', '\n']).to_owned());
                ensure!(
                    secret.as_deref() != Some(""),
                    "OIDC client secret file is empty"
                );
                let auth = Auth::new(
                    AuthConfig {
                        issuer: config
                            .auth
                            .oidc_issuer
                            .clone()
                            .context("set auth.oidc_issuer or NEXUS_OIDC_ISSUER")?,
                        web_client_id: config.auth.web_client_id.clone(),
                        web_scopes: config.auth.web_scopes.clone(),
                        upload_client_id: config.auth.upload_client_id.clone(),
                        upload_scope: config.auth.upload_scope.clone(),
                        token_prefix: config.site.token_prefix.clone(),
                        web_client_secret: secret,
                        redirect: public_url.join("/auth/callback")?,
                        session_key,
                        insecure_cookies: insecure,
                        reviewer_group: config.auth.reviewer_group.clone(),
                        pilot_group: config.auth.pilot_group.clone(),
                        pilot_base_group: config.auth.pilot_base_group.clone(),
                        admin_subjects: config
                            .auth
                            .admin_subjects
                            .iter()
                            .cloned()
                            .collect::<BTreeSet<_>>(),
                    },
                    Arc::clone(&store),
                )
                .await?;
                let origin = public_url.origin().ascii_serialization();
                let client = (!config.ship_targets.is_empty())
                    .then(ship_client)
                    .transpose()?;
                let app = App::new(Arc::clone(&store), auth, config, rate_limit)?
                    .with_highlights_cache(Arc::clone(&highlights))?;
                let address = listener.local_addr()?;
                app.initialize_live().await?;
                // Publish only after all other fallible startup steps have succeeded.
                app.initialize_highlights().await?;
                tracing::info!(%address, "Nexus listening");
                Ok((app, store, client, origin))
            }
            .await;
            let result = match startup {
                Ok((app, store, client, origin)) => {
                    let mut shippers = Vec::new();
                    if let Some(client) = client {
                        for target in app.config().ship_targets.iter().cloned() {
                            let (store, client, origin) =
                                (Arc::clone(&store), client.clone(), origin.clone());
                            shippers.push(tokio::spawn(async move {
                                let Some(store) = store.live() else { return };
                                loop {
                                    if let Err(error) = ship_once(store, &client, &origin, &target, false).await {
                                        tracing::warn!(target = %target.id, %error, "peer shipping failed");
                                    }
                                    tokio::time::sleep(Duration::from_secs(target.poll_interval_secs)).await;
                                }
                            }));
                        }
                    }
                    let shutting_down = app.clone();
                    let result = axum::serve(listener, router(app.clone()))
                        .with_graceful_shutdown(async move {
                            shutdown().await;
                            shutting_down.stop_live_streams();
                        })
                        .await;
                    for task in shippers {
                        task.abort();
                    }
                    app.drain_highlights_sinks().await;
                    result.map_err(Into::into)
                }
                Err(error) => {
                    if let Some(_probes) =
                        guard_cleanup_listeners(cleanup_addrs, listen_guard.as_ref()).await
                    {
                        highlights.clear_sinks_fail_closed().await;
                    }
                    Err(error)
                }
            };
            if let Some(flush) = flush_tracing {
                let flushed = tokio::task::spawn_blocking(flush).await;
                if result.is_ok() {
                    flushed?;
                }
            }
            result?;
        }
    }
    Ok(())
}

#[test]
fn explicit_flags_override_only_their_config_fields() {
    let config = NexusConfig::from_toml_str(
        r#"
        [auth]
        oidc_issuer = "https://oidc.example.test/"
        web_client_id = "file-web"
        web_scopes = "openid groups email"
        upload_client_id = "file-upload"
        upload_scope = "file:write"
        reviewer_group = "file-reviewers"
        pilot_group = "file-pilots"
        pilot_base_group = "file-phemus-users"
        admin_subjects = ["file-admin"]
    "#,
    )
    .unwrap();
    let Command::Serve(args) = Cli::try_parse_from([
        "nexus-server",
        "serve",
        "--web-client-id",
        "cli-web",
        "--pilot-group",
        "cli-pilots",
    ])
    .unwrap()
    .command
    else {
        unreachable!()
    };
    let merged = args.merge_config(config).unwrap();
    assert_eq!(
        merged.auth.oidc_issuer.as_deref(),
        Some("https://oidc.example.test/")
    );
    assert_eq!(merged.auth.web_client_id, "cli-web");
    assert_eq!(merged.auth.web_scopes, "openid groups email");
    assert_eq!(merged.auth.upload_client_id, "file-upload");
    assert_eq!(merged.auth.upload_scope, "file:write");
    assert_eq!(merged.auth.reviewer_group, "file-reviewers");
    assert_eq!(merged.auth.pilot_group, "cli-pilots");
    assert_eq!(merged.auth.pilot_base_group, "file-phemus-users");
    assert_eq!(merged.auth.admin_subjects, ["file-admin"]);
}

#[test]
fn raw_listen_addrs_includes_default_when_env_is_unset() {
    let cli_listen = "127.0.0.1:8790";
    let args = ["--listen", cli_listen, "--typo"].map(OsString::from);
    assert_eq!(
        raw_listen_addrs(&args, None),
        [
            cli_listen.parse::<SocketAddr>().unwrap(),
            DEFAULT_LISTEN.parse().unwrap()
        ]
    );
}

#[test]
fn serve_cleanup_addrs_includes_default_when_env_is_unset() {
    let cli_listen = "127.0.0.1:8790";
    let Command::Serve(args) =
        Cli::try_parse_from(["nexus-server", "serve", "--listen", cli_listen])
            .unwrap()
            .command
    else {
        unreachable!()
    };
    assert_eq!(
        serve_cleanup_addrs(args.listen, None),
        [
            cli_listen.parse::<SocketAddr>().unwrap(),
            DEFAULT_LISTEN.parse().unwrap()
        ]
    );
}

async fn shutdown() {
    #[cfg(unix)]
    if let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    {
        tokio::select! { _ = term.recv() => (), _ = tokio::signal::ctrl_c() => () }
        return;
    }
    let _ = tokio::signal::ctrl_c().await;
}
