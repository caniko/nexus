mod admin;
mod api;
pub(crate) mod feeds;
mod highlights;
mod live;
mod pilots;
mod public;
mod svg;

use crate::{
    auth::{Auth, Browser, sanitize_return_to},
    db::{HighlightsInvalidation, NexusStore, StoreError},
    highlights::{HighlightsCache, HighlightsSinkConfig},
};
use anyhow::Context;
use askama::Template;
use axum::{
    Router,
    extract::{DefaultBodyLimit, OriginalUri, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post, put},
};
use nexus_core::{NexusConfig, SiteConfig, TrackConfig, TrackKind};
use std::{
    sync::{Arc, OnceLock, Weak},
    time::Duration,
};
use tokio::{sync::Semaphore, time::Instant};
use tower_governor::{
    GovernorLayer, governor::GovernorConfigBuilder, key_extractor::GlobalKeyExtractor,
};
#[cfg(any(
    feature = "brick-subject-review",
    feature = "brick-audit",
    feature = "brick-disclosure"
))]
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::{
    compression::{CompressionLayer, DefaultPredicate, Predicate},
    set_header::SetResponseHeaderLayer,
    timeout::TimeoutLayer,
    trace::TraceLayer,
};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(90);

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

struct HighlightsWatcher {
    id: u64,
    cache: Weak<HighlightsCache>,
    task: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Drop for HighlightsWatcher {
    fn drop(&mut self) {
        if let Some(watcher) = self.task.get_mut() {
            watcher.abort();
        }
        if let Some(cache) = self.cache.upgrade() {
            cache.clear_watcher(self.id);
        }
    }
}

#[derive(Clone)]
pub struct App {
    pub(crate) store: Arc<dyn NexusStore>,
    auth: Option<Arc<Auth>>,
    config: Arc<NexusConfig>,
    highlights: Arc<HighlightsCache>,
    highlights_owner: u64,
    highlights_watcher: Arc<OnceLock<HighlightsWatcher>>,
    highlights_ws: Arc<Semaphore>,
    live_streams: Arc<Semaphore>,
    stop_live_streams: tokio::sync::watch::Sender<bool>,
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
        let highlights = Arc::new(HighlightsCache::default());
        let highlights_owner = highlights.claim_owner()?;
        Ok(Self {
            store,
            auth,
            config: Arc::new(config),
            highlights,
            highlights_owner,
            highlights_watcher: Arc::default(),
            highlights_ws: Arc::new(Semaphore::new(256)),
            live_streams: Arc::new(Semaphore::new(16)),
            stop_live_streams: tokio::sync::watch::channel(false).0,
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

    pub fn stop_live_streams(&self) {
        self.stop_live_streams.send_replace(true);
    }

    pub(crate) fn live(&self) -> Result<&dyn crate::db::LiveStore> {
        self.store.live().ok_or(Error::Unavailable)
    }

    pub async fn initialize_live(&self) -> anyhow::Result<()> {
        let origin =
            crate::live::origin(&self.config.site.public_origin).expect("validated origin");
        let store = self.store.live().context("live storage unavailable")?;
        for track in self
            .config
            .tracks
            .iter()
            .filter(|track| track.enabled && track.kind != TrackKind::LiveFeed)
        {
            store.project_publications(track, &origin).await?;
        }
        Ok(())
    }

    #[cfg(feature = "brick-disclosure")]
    async fn project_live_track(&self, track: &TrackConfig) -> Result<()> {
        if let Some(store) = self.store.live() {
            let origin =
                crate::live::origin(&self.config.site.public_origin).expect("validated origin");
            store.project_publications(track, &origin).await?;
        }
        Ok(())
    }

    pub fn with_highlights_sinks(self, config: HighlightsSinkConfig) -> anyhow::Result<Self> {
        self.with_highlights_cache(Arc::new(HighlightsCache::configured(config)?))
    }

    pub fn with_highlights_cache(
        mut self,
        highlights: Arc<HighlightsCache>,
    ) -> anyhow::Result<Self> {
        self.highlights_owner = highlights.claim_owner()?;
        self.highlights = highlights;
        self.highlights_watcher = Arc::default();
        Ok(self)
    }

    #[doc(hidden)]
    pub fn highlights_owner(&self) -> u64 {
        self.highlights_owner
    }

    fn start_highlights_watcher(&self) {
        let watcher_id = self.highlights_owner;
        if !self.highlights.is_owner(watcher_id) {
            return;
        }
        // The App owns cancellation separately from the cache held by the refresh.
        self.highlights_watcher.get_or_init(|| {
            let mut invalidations = self.store.highlights_invalidations();
            let cache = Arc::clone(&self.highlights);
            let store = Arc::clone(&self.store);
            let config = Arc::clone(&self.config);
            let watcher = tokio::spawn(async move {
                use HighlightsInvalidation::{Disconnected, Refresh};

                let refresh = async || {
                    if let Err(error) = cache.refresh(watcher_id, &store, &config, true).await {
                        tracing::warn!(%error, "public highlights invalidation failed");
                    }
                };
                let mut in_flight = None;
                let mut pending_refresh = false;
                loop {
                    tokio::select! {
                        biased;
                        signal = invalidations.recv() => match signal {
                            None | Some(Disconnected) => {
                                cache.fail_closed_disconnected(watcher_id);
                                in_flight = None;
                                pending_refresh = false;
                                if signal.is_none() {
                                    break;
                                }
                            }
                            Some(Refresh) => {
                                if !cache.mark_listener_connected(watcher_id) {
                                    break;
                                }
                                if in_flight.is_none() {
                                    in_flight = Some(Box::pin(refresh()));
                                } else {
                                    pending_refresh = true;
                                }
                            }
                        },
                        () = async {
                            if let Some(refresh) = &mut in_flight {
                                refresh.await;
                            }
                        }, if in_flight.is_some() => {
                            in_flight = (pending_refresh && cache.is_listener_connected(watcher_id))
                                .then(|| Box::pin(refresh()));
                            pending_refresh = false;
                        }
                    }
                }
            });
            HighlightsWatcher {
                id: watcher_id,
                cache: Arc::downgrade(&self.highlights),
                task: tokio::sync::Mutex::new(Some(watcher)),
            }
        });
    }

    /// Subscribe before priming the cache, without scheduling a retry on startup failure.
    pub async fn initialize_highlights(&self) -> anyhow::Result<()> {
        self.highlights.disarm_owned_sinks(self.highlights_owner)?;
        self.start_highlights_watcher();
        self.highlights
            .refresh(self.highlights_owner, &self.store, &self.config, false)
            .await?;
        self.highlights.arm_sinks(self.highlights_owner)
    }

    pub async fn drain_highlights_sinks(&self) {
        if !self.highlights.is_owner(self.highlights_owner) {
            return;
        }
        let deadline = Instant::now() + Duration::from_secs(6);
        if let Some(watcher) = self.highlights_watcher.get() {
            let projection = tokio::time::timeout(Duration::from_secs(2), async {
                if let Some(task) = watcher.task.lock().await.take() {
                    task.abort();
                    let _ = task.await;
                }
                self.highlights
                    .refresh(self.highlights_owner, &self.store, &self.config, false)
                    .await
            })
            .await;
            if !matches!(projection, Ok(Ok(()))) {
                tracing::warn!(?projection, "final public highlights projection failed");
                self.highlights
                    .fail_closed_disconnected(self.highlights_owner);
            }
        }
        self.highlights
            .drain_sinks(
                self.highlights_owner,
                deadline.saturating_duration_since(Instant::now()),
            )
            .await;
    }

    pub async fn refresh_highlights(&self) -> anyhow::Result<()> {
        self.start_highlights_watcher();
        self.highlights
            .refresh(self.highlights_owner, &self.store, &self.config, true)
            .await
    }

    async fn refresh_highlights_after_write(&self) {
        // Finish the refresh even if the response times out after the store committed.
        let app = self.clone();
        if let Err(error) = tokio::spawn(async move {
            if let Err(error) = app.refresh_highlights().await {
                tracing::error!(%error, "public highlights refresh failed");
            }
        })
        .await
        {
            tracing::error!(%error, "public highlights refresh task failed");
        }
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
            sign_in_url: login_url(&sanitize_return_to(Some(path))),
            title: if title.is_empty() {
                self.config.site.title.clone()
            } else {
                format!("{title} · {}", self.config.site.title)
            },
            description: description.to_owned(),
            signed_in: false,
            reviewer: false,
            pilot_workspace: false,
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
        matches!(track.kind, TrackKind::Dandi | TrackKind::SubjectReview)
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
    sign_in_url: String,
    title: String,
    description: String,
    signed_in: bool,
    reviewer: bool,
    pilot_workspace: bool,
    private: bool,
}

impl Page<'_> {
    fn beloda_public(&self) -> bool {
        !self.private && self.site.org_url.as_deref() == Some("https://beloda.co")
    }

    fn with_session(mut self, browser: Option<&Browser>) -> Self {
        self.signed_in = browser.is_some();
        self.reviewer = browser.is_some_and(Browser::reviewer);
        self.pilot_workspace = browser.is_some_and(Browser::pilot_workspace_access);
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
                    || (matches!(track.kind, TrackKind::Dandi | TrackKind::SubjectReview)
                        && cfg!(feature = "brick-disclosure"))),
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
                    | "pilots"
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
        TrackKind::LiveFeed => true,
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Error {
    Bad(&'static str),
    Unauthorized,
    Forbidden,
    NotFound,
    Conflict,
    TooLarge,
    Unavailable,
    Internal,
    Indeterminate,
}

impl Error {
    pub fn internal(err: impl std::fmt::Debug) -> Self {
        tracing::error!(error = ?err, "request failed");
        Self::Internal
    }

    fn status_and_message(self) -> (StatusCode, &'static str) {
        match self {
            Self::Bad(message) => (StatusCode::BAD_REQUEST, message),
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "authentication required"),
            Self::Forbidden => (StatusCode::FORBIDDEN, "operation not permitted"),
            Self::NotFound => (StatusCode::NOT_FOUND, "not found"),
            Self::Conflict => (StatusCode::CONFLICT, "content or state conflict"),
            Self::TooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "payload exceeds size limits"),
            Self::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "temporarily unavailable"),
            Self::Internal => (StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
            Self::Indeterminate => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Commit outcome is unknown; refresh the console before retrying.",
            ),
        }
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
            StoreError::Indeterminate(error) => {
                tracing::error!(?error, "moderation commit outcome is unknown");
                Self::Indeterminate
            }
        }
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let (status, text) = self.status_and_message();
        (status, axum::Extension(self), text).into_response()
    }
}

pub(crate) type Result<T> = std::result::Result<T, Error>;

fn render(view: impl Template) -> Result<Html<String>> {
    Ok(Html(view.render().map_err(Error::internal)?))
}

fn login_url(path: &str) -> String {
    if path == "/" {
        "/auth/login".into()
    } else {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("next", path)
            .finish();
        format!("/auth/login?{query}")
    }
}

#[derive(Template)]
#[template(path = "error.html")]
struct ErrorPage<'a> {
    page: Page<'a>,
    title: &'a str,
    message: &'a str,
    action: &'a str,
    action_url: String,
}

async fn browser_errors(
    State(app): State<App>,
    OriginalUri(uri): OriginalUri,
    request: Request,
    next: Next,
) -> Response {
    let path = uri.path();
    if matches!(path, "/api" | "/healthz" | "/readyz") || path.starts_with("/api/") {
        return next.run(request).await;
    }
    let is_get = request.method() == Method::GET;
    let headers = request.headers().clone();
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    let mut response = next.run(request).await;
    let status = response.status();
    if !(status.is_client_error() || status.is_server_error())
        || response
            .headers()
            .get(header::CONTENT_TYPE)
            .is_some_and(|value| value.as_bytes().starts_with(b"text/html"))
    {
        return response;
    }
    let browser = if status.is_client_error()
        && !matches!(
            status,
            StatusCode::TOO_MANY_REQUESTS | StatusCode::REQUEST_TIMEOUT
        ) {
        tokio::time::timeout_at(deadline, app.browser_session(&headers))
            .await
            .ok()
            .and_then(std::result::Result::ok)
            .flatten()
    } else {
        None
    };
    let title = status.canonical_reason().unwrap_or("Request failed");
    let message = if status == StatusCode::FORBIDDEN
        && (path == "/admin/pilots" || path.starts_with("/admin/pilots/"))
        && browser.as_ref().is_some_and(|b| !b.admin)
    {
        "Administrator permissions are required to manage pilot workspaces."
    } else if status == StatusCode::FORBIDDEN
        && (path == "/admin" || path.starts_with("/admin/"))
        && browser.as_ref().is_some_and(|b| !b.reviewer())
    {
        "Your account does not have reviewer or administrator permissions."
    } else if status == StatusCode::FORBIDDEN
        && (path == "/pilots"
            || path.starts_with("/pilots/")
            || path == "/phemus/pilot"
            || path.starts_with("/phemus/pilot/"))
        && browser
            .as_ref()
            .is_some_and(|b| !b.pilot_workspace_access())
    {
        "Your account does not have Phemus pilot workspace access."
    } else {
        response
            .extensions()
            .get::<Error>()
            .map_or(title, |error| error.status_and_message().1)
    };
    // Not Found can conceal private records, and sign-in can only return by GET.
    let page_path = if status == StatusCode::NOT_FOUND || !is_get || path == "/auth/sessions" {
        "/"
    } else {
        path
    };
    let page = app
        .page("error", page_path, title, message)
        .with_session(browser.as_ref())
        .private(true);
    let (action, action_url) = match status {
        StatusCode::UNAUTHORIZED if !app.is_static() => ("Sign in", page.sign_in_url.clone()),
        StatusCode::FORBIDDEN if page.signed_in => ("Sign out", "/auth/logout".into()),
        _ => ("Home", "/".into()),
    };
    let html = render(ErrorPage {
        title,
        message,
        action,
        action_url,
        page,
    });
    if let Ok(Html(html)) = html {
        response.headers_mut().remove(header::CONTENT_LENGTH);
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        *response.body_mut() = axum::body::Body::from(html);
    }
    response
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
        .merge(
            Router::new()
                .route(
                    "/api/public/v1/values",
                    get(live::values).options(highlights::options),
                )
                .route(
                    "/api/public/v1/values/{track}/{key}",
                    get(live::value).options(highlights::options),
                )
                .route(
                    "/api/public/v1/values/batch",
                    post(live::batch).options(live::batch_options),
                )
                .route(
                    "/api/public/v1/developments",
                    get(live::developments).options(highlights::options),
                )
                .route(
                    "/api/public/v1/stream",
                    get(live::stream).options(live::stream_options),
                )
                .route_layer(middleware::from_fn(live::cors)),
        )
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
            .layer(middleware::from_fn_with_state(app.clone(), browser_errors))
            .layer(SetResponseHeaderLayer::if_not_present(
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(CSP),
            ))
            .with_state(app);
    }
    app.start_highlights_watcher();
    let governor = GovernorConfigBuilder::default()
        .key_extractor(GlobalKeyExtractor)
        .period(app.rate_limit.period)
        .burst_size(app.rate_limit.burst)
        .finish()
        .expect("validated rate limit");
    let routes = public_routes()
        .route(
            "/api/public/v1/highlights",
            get(highlights::json).options(highlights::options),
        )
        .route(
            "/api/public/v1/highlights.bin",
            get(highlights::bin).options(highlights::options),
        )
        .route("/api/public/v1/highlights/ws", get(highlights::ws))
        .route("/api/v1/{track}/values", put(live::put_values))
        .route("/api/v1/{track}/developments", post(live::post_development))
        .route("/api/v1/federation/ingest", post(live::ingest))
        .route("/auth/login", get(admin::login))
        .route("/auth/callback", get(admin::callback))
        .route("/auth/logout", get(admin::logout_page).post(admin::logout))
        .route("/auth/sessions", get(admin::sessions_page))
        .route("/auth/sessions/revoke", post(admin::revoke_session))
        .route(
            "/auth/sessions/revoke-others",
            post(admin::revoke_other_sessions),
        )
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
        .route("/admin/moderation/bulk", post(admin::moderation_bulk))
        .route("/admin/principals/disable", post(admin::disable_form))
        .route("/admin/principals/{id}/disable", post(admin::disable))
        .route("/admin/principals/{id}/enable", post(admin::enable))
        .route("/admin/tokens", get(admin::tokens).post(admin::mint))
        .route("/admin/tokens/{id}/revoke", post(admin::revoke))
        .route("/pilots/workspace", get(pilots::workspace_home))
        .route("/pilots/workspace/{slug}", get(pilots::workspace_detail))
        .route(
            "/pilots/workspace/{slug}/deliverables/{id}",
            get(pilots::workspace_deliverable_download),
        )
        .route("/phemus/pilot", get(pilots::phemus_pilot_home))
        .route(
            "/api/v1/pilots/workspaces",
            get(pilots::api_list_workspaces),
        )
        .route(
            "/api/v1/pilots/workspaces/{slug}",
            get(pilots::api_get_workspace),
        )
        .route(
            "/api/v1/pilots/workspaces/{slug}/deliverables/{id}",
            get(pilots::api_download_deliverable),
        )
        .route("/admin/pilots", get(pilots::admin_index))
        .route(
            "/admin/pilots/workspaces",
            post(pilots::admin_upsert_workspace),
        )
        .route(
            "/admin/pilots/workspaces/{slug}/members",
            post(pilots::admin_bind_member),
        )
        .route(
            "/admin/pilots/workspaces/{slug}/members/remove",
            post(pilots::admin_unbind_member),
        )
        .route(
            "/admin/pilots/workspaces/{slug}/deliverables/{id}/delete",
            post(pilots::admin_delete_deliverable),
        )
        .merge(
            Router::new()
                .route(
                    "/admin/pilots/workspaces/{slug}/deliverables",
                    post(pilots::admin_attach_deliverable),
                )
                .route_layer(DefaultBodyLimit::max(
                    crate::db::pilots::MAX_PILOT_DELIVERABLE_BYTES * 2 + 64 * 1024,
                )),
        )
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
        .merge(
            Router::new()
                .route("/admin/{track}/feedback", post(admin::feedback))
                // A URL-encoded byte can take three wire bytes. Let the handler
                // enforce the document limit after authentication and CSRF.
                .route_layer(DefaultBodyLimit::max(
                    nexus_core::json::MAX_MANIFEST_BYTES * 3 + 16 * 1024,
                )),
        )
        .merge(
            Router::new()
                .route(
                    "/api/v1/{track}/feedback/{id}",
                    put(api::feedback).get(api::feedback_get),
                )
                .route_layer(RequestBodyLimitLayer::new(
                    nexus_core::json::MAX_MANIFEST_BYTES,
                )),
        );
    routes
        // Include the fallback so unmatched admin GETs are gated and rate limited too.
        .layer(middleware::from_fn_with_state(app.clone(), admin::require_login))
        .layer(GovernorLayer::new(governor))
        .route("/healthz", get(|| async { "ok\n" }))
        .route("/readyz", get(ready))
        .layer(DefaultBodyLimit::max(2 * 1024 * 1024))
        .layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, REQUEST_TIMEOUT))
        .layer(middleware::from_fn(live::cors_errors))
        .layer(middleware::from_fn_with_state(app.clone(), browser_errors))
        // A coded response must not reuse the strong ETag of the identity bytes.
        .layer(CompressionLayer::new().compress_when(DefaultPredicate::new().and(
            |_: StatusCode, _: axum::http::Version, headers: &HeaderMap, _: &axum::http::Extensions| {
                !headers.contains_key(header::ETAG)
            },
        )))
        .layer(TraceLayer::new_for_http().make_span_with(|request: &axum::extract::Request| {
            tracing::info_span!("http.request", method = %request.method(), route = request.extensions().get::<axum::extract::MatchedPath>().map(axum::extract::MatchedPath::as_str).unwrap_or(""))
        }))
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, to_bytes};
    use tower::ServiceExt;

    #[tokio::test]
    async fn browser_timeout_renders_html() {
        let app = App::new_static(
            Arc::new(crate::db::MemoryStore::default()),
            NexusConfig::default(),
        )
        .unwrap();
        let response = Router::new()
            .route("/method", get(std::future::pending::<&'static str>))
            .layer(TimeoutLayer::with_status_code(
                StatusCode::REQUEST_TIMEOUT,
                Duration::ZERO,
            ))
            .layer(middleware::from_fn_with_state(app, browser_errors))
            .oneshot(
                Request::builder()
                    .uri("/method")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "text/html; charset=utf-8"
        );
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let html = std::str::from_utf8(&body).unwrap();
        assert!(html.contains("<h1>Request Timeout</h1>"));
        assert!(html.contains("href=\"/style.css\""));
    }
}
