mod admin;
mod api;
pub(crate) mod feeds;
mod public;
mod svg;

use crate::{
    auth::{Auth, Browser},
    db::{NexusStore, StoreError},
};
use askama::Template;
use axum::{
    Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use nexus_core::{NexusConfig, SiteConfig, TrackConfig, TrackKind};
use std::{sync::Arc, time::Duration};
use tower_governor::{
    GovernorLayer, governor::GovernorConfigBuilder, key_extractor::GlobalKeyExtractor,
};
use tower_http::{
    compression::CompressionLayer, set_header::SetResponseHeaderLayer, timeout::TimeoutLayer,
    trace::TraceLayer,
};
#[cfg(any(
    feature = "brick-subject-review",
    feature = "brick-audit",
    feature = "brick-disclosure"
))]
use {axum::routing::put, tokio::sync::Semaphore, tower_http::limit::RequestBodyLimitLayer};

/// Per-process request budget, independent of any client-supplied proxy headers.
#[derive(Clone, Copy)]
pub struct RateLimit {
    period: Duration,
    burst: u32,
}

impl RateLimit {
    pub fn new(rps: u32, burst: u32) -> Option<Self> {
        (rps > 0 && rps <= 1_000_000_000 && burst > 0).then(|| Self {
            period: Duration::from_nanos(1_000_000_000_u64.div_ceil(u64::from(rps))),
            burst,
        })
    }
}

impl Default for RateLimit {
    fn default() -> Self {
        Self {
            period: Duration::from_millis(20),
            burst: 100,
        }
    }
}

#[derive(Clone)]
pub struct App {
    pub(crate) store: Arc<dyn NexusStore>,
    auth: Option<Arc<Auth>>,
    config: Arc<NexusConfig>,
    rate_limit: RateLimit,
    #[cfg(any(
        feature = "brick-subject-review",
        feature = "brick-audit",
        feature = "brick-disclosure"
    ))]
    uploads: Arc<Semaphore>,
}

impl App {
    pub fn new(
        store: Arc<dyn NexusStore>,
        auth: Auth,
        config: NexusConfig,
        rate_limit: RateLimit,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            auth.config.token_prefix == config.site.token_prefix,
            "authentication token prefix must match site.token_prefix"
        );
        Self::configured(store, Some(Arc::new(auth)), config, rate_limit)
    }

    /// Construct the public read-only application without contacting an OIDC provider.
    pub fn new_static(store: Arc<dyn NexusStore>, config: NexusConfig) -> anyhow::Result<Self> {
        Self::configured(store, None, config, RateLimit::default())
    }

    fn configured(
        store: Arc<dyn NexusStore>,
        auth: Option<Arc<Auth>>,
        mut config: NexusConfig,
        rate_limit: RateLimit,
    ) -> anyhow::Result<Self> {
        config.tracks = validated_effective_tracks(&config)?;
        Ok(Self {
            store,
            auth,
            config: Arc::new(config),
            rate_limit,
            #[cfg(any(
                feature = "brick-subject-review",
                feature = "brick-audit",
                feature = "brick-disclosure"
            ))]
            uploads: Arc::new(Semaphore::new(4)),
        })
    }

    pub fn config(&self) -> &NexusConfig {
        &self.config
    }

    pub(crate) fn static_view(&self) -> Self {
        Self {
            auth: None,
            ..self.clone()
        }
    }

    fn is_static(&self) -> bool {
        self.auth.is_none()
    }

    fn auth(&self) -> Result<&Auth> {
        self.auth.as_deref().ok_or(Error::NotFound)
    }

    async fn browser_session(&self, headers: &HeaderMap) -> Result<Option<Browser>> {
        match &self.auth {
            Some(auth) if !headers.contains_key(header::AUTHORIZATION) => {
                auth.browser(headers).await
            }
            _ => Ok(None),
        }
    }

    fn page<'a>(&'a self, active: &'a str, path: &str, title: &str, description: &str) -> Page<'a> {
        Page {
            site: &self.config.site,
            navigation: self
                .config
                .tracks
                .iter()
                .filter(|track| track.enabled)
                .collect(),
            active,
            static_mode: self.is_static(),
            canonical_url: format!("{}{path}", feeds::origin(self)),
            title: if title.is_empty() {
                self.config.site.title.clone()
            } else {
                format!("{title} · {}", self.config.site.title)
            },
            description: description.to_owned(),
            signed_in: false,
            reviewer: false,
            private: false,
        }
    }

    pub fn track(&self, id: &str) -> Result<&TrackConfig> {
        self.config
            .tracks
            .iter()
            .find(|t| t.enabled && t.id == id)
            .ok_or(Error::NotFound)
    }

    pub fn kind_track(&self, id: &str, kind: TrackKind) -> Result<&TrackConfig> {
        let track = self.track(id)?;
        (track.kind == kind).then_some(track).ok_or(Error::NotFound)
    }

    pub fn review_track(&self, id: &str) -> Result<&TrackConfig> {
        let track = self.track(id)?;
        (track.kind != TrackKind::Audit)
            .then_some(track)
            .ok_or(Error::NotFound)
    }

    pub fn disclosure_track(&self, id: &str) -> Result<&TrackConfig> {
        let track = self.review_track(id)?;
        track.disclosure.then_some(track).ok_or(Error::NotFound)
    }
}

struct Page<'a> {
    site: &'a SiteConfig,
    navigation: Vec<&'a TrackConfig>,
    active: &'a str,
    static_mode: bool,
    canonical_url: String,
    title: String,
    description: String,
    signed_in: bool,
    reviewer: bool,
    private: bool,
}

impl Page<'_> {
    fn with_session(mut self, browser: Option<&Browser>) -> Self {
        self.signed_in = browser.is_some();
        self.reviewer = browser.is_some_and(Browser::reviewer);
        self
    }

    fn private(mut self, private: bool) -> Self {
        self.private = private;
        self
    }
}

const CSP: &str = "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

pub(crate) fn validated_effective_tracks(config: &NexusConfig) -> anyhow::Result<Vec<TrackConfig>> {
    let config = NexusConfig {
        tracks: effective_tracks(config),
        ..config.clone()
    };
    config.validate()?;
    for track in config.tracks.iter().filter(|track| track.enabled) {
        anyhow::ensure!(
            track_supported(track.kind)
                && (!track.disclosure
                    || (track.kind != TrackKind::Audit && cfg!(feature = "brick-disclosure"))),
            "track '{}' requires an unsupported capability",
            track.id
        );
        anyhow::ensure!(
            !matches!(
                track.id.as_str(),
                "healthz"
                    | "readyz"
                    | "admin"
                    | "auth"
                    | "api"
                    | "principals"
                    | "tokens"
                    | "method"
                    | "fonts"
            ),
            "track '{}' uses a reserved route",
            track.id
        );
    }
    Ok(config.tracks)
}

fn effective_tracks(config: &NexusConfig) -> Vec<TrackConfig> {
    if !config.tracks.is_empty() {
        return config.tracks.clone();
    }
    [
        (
            "reviews",
            TrackKind::Dandi,
            "DANDI reviews",
            cfg!(feature = "brick-disclosure"),
        ),
        ("audits", TrackKind::Audit, "Audits", false),
    ]
    .into_iter()
    .filter(|(_, kind, _, _)| track_supported(*kind))
    .map(|(id, kind, title, disclosure)| TrackConfig {
        id: id.into(),
        kind,
        title: title.into(),
        short_title: title.into(),
        description: title.into(),
        project_url: None,
        enabled: true,
        disclosure,
        required_files: if kind == TrackKind::Audit {
            vec!["manifest.json".into(), "report.md".into()]
        } else {
            vec![]
        },
        optional_kinds: vec![],
        metric_tables: vec![],
    })
    .collect()
}

pub(crate) fn track_supported(kind: TrackKind) -> bool {
    match kind {
        TrackKind::Dandi => cfg!(feature = "brick-dandi"),
        TrackKind::SubjectReview => cfg!(feature = "brick-subject-review"),
        TrackKind::Audit => cfg!(feature = "brick-audit"),
    }
}

#[derive(Debug)]
pub enum Error {
    Bad(&'static str),
    Unauthorized,
    Forbidden,
    NotFound,
    Conflict,
    TooLarge,
    Unavailable,
    Internal,
}

impl Error {
    pub fn internal(err: impl std::fmt::Debug) -> Self {
        tracing::error!(error = ?err, "request failed");
        Self::Internal
    }
}

impl From<nexus_core::Error> for Error {
    fn from(e: nexus_core::Error) -> Self {
        match e {
            nexus_core::Error::Invalid(msg) => Self::Bad(msg),
            nexus_core::Error::Schema(name) => Self::Bad(name),
            nexus_core::Error::Json(_) => Self::Bad("malformed JSON or invalid field type"),
            nexus_core::Error::Conflict => Self::Conflict,
            nexus_core::Error::TooLarge => Self::TooLarge,
        }
    }
}

impl From<StoreError> for Error {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::NotFound => Self::NotFound,
            StoreError::Conflict => Self::Conflict,
            StoreError::Unauthorized => Self::Unauthorized,
            StoreError::Forbidden => Self::Forbidden,
            StoreError::Invalid(err) => err.into(),
            StoreError::Backend(err) => Self::internal(err),
        }
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let (status, text) = match self {
            Self::Bad(message) => (StatusCode::BAD_REQUEST, message),
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "authentication required"),
            Self::Forbidden => (StatusCode::FORBIDDEN, "operation not permitted"),
            Self::NotFound => (StatusCode::NOT_FOUND, "not found"),
            Self::Conflict => (StatusCode::CONFLICT, "content or state conflict"),
            Self::TooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "payload exceeds size limits"),
            Self::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "temporarily unavailable"),
            Self::Internal => (StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
        };
        (status, text).into_response()
    }
}

pub(crate) type Result<T> = std::result::Result<T, Error>;

fn render(view: impl Template) -> Result<Html<String>> {
    Ok(Html(view.render().map_err(Error::internal)?))
}

pub(crate) fn public_routes() -> Router<App> {
    Router::new()
        .route("/", get(public::home))
        .route("/favicon.svg", get(public::favicon))
        .route("/style.css", get(public::style))
        .route("/fonts/{name}", get(public::font))
        .route("/method", get(public::method))
        .route("/{track}/method", get(public::track_method))
        .route("/sitemap.xml", get(feeds::sitemap))
        .route("/robots.txt", get(feeds::robots))
        .route("/llms.txt", get(feeds::llms))
        .route("/feed.xml", get(feeds::site_atom))
        .route("/{track}/feed.xml", get(feeds::track_atom))
        .route("/{track}/rss.xml", get(feeds::track_rss))
        .route("/{track}", get(public::track_index))
        .route("/{track}/dandisets/{id}", get(public::dandiset))
        .route("/{track}/subjects/{id}", get(public::subject))
        .route("/{track}/reviews/{id}", get(public::review))
        .route("/{track}/schema/{name}", get(public::schema))
        .route("/{track}/data/results.tsv", get(public::results))
        .route(
            "/{track}/data/results.spreadsheet.tsv",
            get(public::spreadsheet_results),
        )
        .route("/{track}/data/impact.json", get(public::impact_json))
        .route("/{track}/artifacts/{sha}", get(public::get_artifact))
        .route("/{track}/bundles/{id}", get(public::bundle))
        .route(
            "/{track}/reviews/{id}/{citation}",
            get(feeds::review_citation),
        )
        .route(
            "/{track}/bundles/{id}/{citation}",
            get(feeds::bundle_citation),
        )
}

pub(crate) use public::{FONTS, schema_names};

pub fn router(app: App) -> Router {
    if app.is_static() {
        return public_routes()
            .layer(SetResponseHeaderLayer::if_not_present(
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(CSP),
            ))
            .with_state(app);
    }
    let governor = GovernorConfigBuilder::default()
        .key_extractor(GlobalKeyExtractor)
        .period(app.rate_limit.period)
        .burst_size(app.rate_limit.burst)
        .finish()
        .expect("validated rate limit");
    let routes = public_routes()
        .route("/auth/login", get(admin::login))
        .route("/auth/callback", get(admin::callback))
        .route("/auth/logout", get(admin::logout_page).post(admin::logout))
        .route("/admin", get(admin::index))
        .route("/admin/{track}", get(admin::track_index))
        .route(
            "/admin/{track}/reviews/{id}/state",
            post(admin::review_state),
        )
        .route(
            "/admin/{track}/bundles/{id}/publish",
            post(admin::audit_state),
        )
        .route("/admin/principals/disable", post(admin::disable_form))
        .route("/admin/principals/{id}/disable", post(admin::disable))
        .route("/admin/tokens", get(admin::tokens).post(admin::mint))
        .route("/admin/tokens/{id}/revoke", post(admin::revoke))
        .route("/api/v1/whoami", get(api::whoami));
    #[cfg(feature = "brick-subject-review")]
    let routes = routes.merge(
        Router::new()
            .route(
                "/api/v1/{track}/reviews/{id}",
                put(api::review_put).get(api::review_get),
            )
            .route_layer(RequestBodyLimitLayer::new(nexus_core::bundle::WIRE_LIMIT)),
    );
    #[cfg(feature = "brick-audit")]
    let routes = routes.merge(
        Router::new()
            .route(
                "/api/v1/{track}/bundles/{id}",
                put(api::audit_put).get(api::audit_get),
            )
            .route_layer(RequestBodyLimitLayer::new(nexus_core::bundle::WIRE_LIMIT)),
    );
    #[cfg(feature = "brick-dandi")]
    let routes = routes.merge(
        Router::new()
            .route(
                "/api/v1/{track}/dandisets/{id}",
                put(api::metadata).get(api::metadata_get),
            )
            .route_layer(RequestBodyLimitLayer::new(
                nexus_core::json::MAX_MANIFEST_BYTES,
            )),
    );
    #[cfg(feature = "brick-disclosure")]
    let routes = routes
        .route("/admin/{track}/feedback", post(admin::feedback))
        .merge(
            Router::new()
                .route("/api/v1/{track}/feedback/{id}", put(api::feedback))
                .route_layer(RequestBodyLimitLayer::new(
                    nexus_core::json::MAX_MANIFEST_BYTES,
                )),
        );
    routes
        .route_layer(GovernorLayer::new(governor))
        .route("/healthz", get(|| async { "ok\n" }))
        .route("/readyz", get(ready))
        .layer(DefaultBodyLimit::max(2 * 1024 * 1024))
        .layer(CompressionLayer::new())
        .layer(TraceLayer::new_for_http().make_span_with(|request: &axum::extract::Request| {
            tracing::info_span!("http.request", method = %request.method(), route = request.extensions().get::<axum::extract::MatchedPath>().map(axum::extract::MatchedPath::as_str).unwrap_or(""))
        }))
        .layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, Duration::from_secs(90)))
        .layer(SetResponseHeaderLayer::if_not_present(header::CACHE_CONTROL, HeaderValue::from_static("no-store")))
        .layer(SetResponseHeaderLayer::if_not_present(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer")))
        .layer(SetResponseHeaderLayer::if_not_present(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")))
        .layer(SetResponseHeaderLayer::if_not_present(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")))
        .layer(SetResponseHeaderLayer::if_not_present(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(CSP)))
        .with_state(app)
}

async fn ready(State(app): State<App>) -> Result<&'static str> {
    app.store.ready().await.map_err(|err| {
        tracing::error!(error = ?err, "readiness check failed");
        Error::Unavailable
    })?;
    Ok("ok\n")
}
