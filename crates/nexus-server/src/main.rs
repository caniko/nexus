use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand};
use nexus_core::NexusConfig;
use nexus_server::{
    auth::{Auth, AuthConfig},
    db::{MemoryStore, NexusStore, PgStore},
    web::{App, RateLimit, router},
};
use std::{
    collections::BTreeSet,
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
};
use tracing_subscriber::{EnvFilter, prelude::*};
use url::Url;

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Serve(Box<ServeArgs>),
    Db {
        #[command(subcommand)]
        command: DbCommand,
    },
    #[cfg(unix)]
    Tokens {
        #[command(subcommand)]
        command: TokensCommand,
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
    #[arg(long, env = "NEXUS_LISTEN", default_value = "127.0.0.1:8780")]
    listen: SocketAddr,
    #[arg(long, env = "NEXUS_OIDC_ISSUER")]
    issuer: Option<String>,
    #[arg(long, env = "NEXUS_WEB_CLIENT_ID")]
    web_client_id: Option<String>,
    #[arg(long, env = "NEXUS_UPLOAD_CLIENT_ID")]
    upload_client_id: Option<String>,
    #[arg(long, env = "NEXUS_UPLOAD_SCOPE")]
    upload_scope: Option<String>,
    #[arg(long, env = "NEXUS_PUBLIC_URL")]
    public_url: Option<Url>,
    #[arg(long, env = "NEXUS_REVIEWER_GROUP")]
    reviewer_group: Option<String>,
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

#[tokio::main]
async fn main() -> Result<()> {
    match Cli::parse().command {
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
            config.validate()?;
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
        Command::Serve(args) => {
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
            let flush_tracing = init_tracing(config.telemetry.otlp_endpoint.as_deref())?;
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
                    upload_client_id: config.auth.upload_client_id.clone(),
                    upload_scope: config.auth.upload_scope.clone(),
                    token_prefix: config.site.token_prefix.clone(),
                    web_client_secret: secret,
                    redirect: public_url.join("/auth/callback")?,
                    session_key,
                    insecure_cookies: insecure,
                    reviewer_group: config.auth.reviewer_group.clone(),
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
            let listener = tokio::net::TcpListener::bind(listen).await?;
            tracing::info!(address = %listener.local_addr()?, "Nexus listening");
            let result = axum::serve(listener, router(App::new(store, auth, config, rate_limit)?))
                .with_graceful_shutdown(shutdown())
                .await;
            tokio::task::spawn_blocking(flush_tracing).await?;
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
        upload_client_id = "file-upload"
        upload_scope = "file:write"
        reviewer_group = "file-reviewers"
        admin_subjects = ["file-admin"]
    "#,
    )
    .unwrap();
    let Command::Serve(args) =
        Cli::try_parse_from(["nexus-server", "serve", "--web-client-id", "cli-web"])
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
    assert_eq!(merged.auth.upload_client_id, "file-upload");
    assert_eq!(merged.auth.upload_scope, "file:write");
    assert_eq!(merged.auth.reviewer_group, "file-reviewers");
    assert_eq!(merged.auth.admin_subjects, ["file-admin"]);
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
