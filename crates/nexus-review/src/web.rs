//! Axum pages and JSON endpoints. No route changes adapter data.

use std::{io, net::SocketAddr, sync::Arc};

use askama::Template;
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::get,
};
use tokio::net::TcpListener;

use crate::{AdapterError, ReviewAdapter, model::*};

type Adapter = Arc<dyn ReviewAdapter>;

pub fn router(adapter: Arc<dyn ReviewAdapter>) -> Router {
    Router::new()
        .route("/", get(overview))
        .route("/items/{id}", get(detail))
        .route("/groups", get(groups))
        .route("/api/overview", get(api_overview))
        .route("/api/items", get(api_items))
        .route("/api/items/{id}", get(api_detail))
        .route("/api/groups", get(api_groups))
        .route(
            "/style.css",
            get(|| async {
                asset(
                    "text/css; charset=utf-8",
                    include_str!("../static/style.css"),
                )
            }),
        )
        .route(
            "/app.js",
            get(|| async {
                asset(
                    "text/javascript; charset=utf-8",
                    include_str!("../static/app.js"),
                )
            }),
        )
        .route(
            "/favicon.svg",
            get(|| async { asset("image/svg+xml", include_str!("../static/favicon.svg")) }),
        )
        .with_state(adapter)
}

/// A bound review HTTP server; accepts connections once run.
pub struct BoundServer {
    listener: TcpListener,
    addr: SocketAddr,
    router: Router,
}

pub async fn serve(adapter: Arc<dyn ReviewAdapter>, addr: SocketAddr) -> io::Result<BoundServer> {
    let listener = TcpListener::bind(addr).await?;
    let addr = listener.local_addr()?;
    Ok(BoundServer {
        listener,
        addr,
        router: router(adapter),
    })
}

impl BoundServer {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub async fn run_until_shutdown(self) -> io::Result<()> {
        let (shutdown, signal) = tokio::sync::oneshot::channel();
        axum::serve(self.listener, self.router)
            .with_graceful_shutdown(async move {
                let _ = shutdown.send(tokio::signal::ctrl_c().await);
            })
            .await?;
        signal.await.unwrap_or(Ok(()))
    }
}

enum WebError {
    NotFound,
    Adapter(AdapterError),
}

impl From<AdapterError> for WebError {
    fn from(error: AdapterError) -> Self {
        Self::Adapter(error)
    }
}

impl IntoResponse for WebError {
    fn into_response(self) -> Response {
        match self {
            Self::NotFound => (StatusCode::NOT_FOUND, "Not found").into_response(),
            Self::Adapter(AdapterError::BadRequest(message)) => {
                (StatusCode::BAD_REQUEST, message).into_response()
            }
            Self::Adapter(AdapterError::Internal(_)) => {
                (StatusCode::INTERNAL_SERVER_ERROR, "Review unavailable").into_response()
            }
        }
    }
}

async fn read<T: Send + 'static>(
    adapter: Adapter,
    f: impl FnOnce(&dyn ReviewAdapter) -> Result<T, WebError> + Send + 'static,
) -> Result<T, WebError> {
    tokio::task::spawn_blocking(move || f(adapter.as_ref()))
        .await
        .map_err(|error| AdapterError::Internal(error.to_string()))?
}

fn page(template: impl Template) -> Result<Response, WebError> {
    let html = template
        .render()
        .map_err(|error| AdapterError::Internal(error.to_string()))?;
    Ok((
        [
            (header::CONTENT_SECURITY_POLICY, "default-src 'none'; style-src 'self'; img-src 'self' data:; script-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        Html(html),
    ).into_response())
}

fn asset(mime: &'static str, text: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, mime),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        text,
    )
        .into_response()
}

#[derive(Template)]
#[template(path = "overview.html")]
struct OverviewPage {
    overview: ReviewOverview,
    results: ItemPage,
    query: ItemQuery,
    sort_options: &'static [(&'static str, &'static str)],
}

impl OverviewPage {
    fn tab_href(&self, tab: &str) -> String {
        let mut query = self.query.clone();
        query.tab = Some(tab.to_owned());
        query.page = None;
        href("/", &query)
    }

    fn sort_href(&self, key: &str) -> String {
        let mut query = self.query.clone();
        let desc = query.sort_key() == key && query.dir.unwrap_or_default() == SortDir::Asc;
        query.sort = Some(key.to_owned());
        query.dir = Some(if desc { SortDir::Desc } else { SortDir::Asc });
        query.page = None;
        href("/", &query)
    }

    fn sort_state(&self, key: &str) -> &'static str {
        match (
            self.query.sort_key() == key,
            self.query.dir.unwrap_or_default(),
        ) {
            (true, SortDir::Asc) => "ascending",
            (true, SortDir::Desc) => "descending",
            (false, _) => "none",
        }
    }

    fn page_href(&self, number: usize) -> String {
        let mut query = self.query.clone();
        query.page = Some(number);
        href("/", &query)
    }

    fn item_href(&self, id: &str) -> String {
        let mut query = self.query.clone();
        query.page = Some(self.results.page);
        item_href(id, &query)
    }
}

async fn overview(
    State(adapter): State<Adapter>,
    Query(query): Query<ItemQuery>,
) -> Result<Response, WebError> {
    read(adapter, move |adapter| {
        page(OverviewPage {
            overview: adapter.overview()?,
            results: adapter.list_items(&query)?,
            query,
            sort_options: &[
                ("id", "ID"),
                ("status", "Status"),
                ("review_tags", "Review tags"),
                ("tags", "Tag count"),
            ],
        })
    })
    .await
}

#[derive(Template)]
#[template(path = "detail.html")]
struct DetailPage {
    detail: ReviewItemDetail,
    query: ItemQuery,
}

impl DetailPage {
    fn item_href(&self, id: &str) -> String {
        let mut query = self.query.clone();
        query.page = None;
        item_href(id, &query)
    }

    fn back_href(&self) -> String {
        let mut query = self.query.clone();
        if let Some((index, _)) = self.detail.position {
            let page = (index.saturating_sub(1) / query.per_page()) + 1;
            query.page = (page > 1).then_some(page);
        }
        href("/", &query)
    }

    fn plot_src(&self, svg: &TrustedSvg) -> String {
        const STYLE: &str = include_str!("../static/plots.css");
        let raw = svg.as_str().trim();
        let mut quote = None;
        let end = raw.char_indices().find_map(|(i, c)| match (quote, c) {
            (Some(q), c) if q == c => {
                quote = None;
                None
            }
            (None, '"' | '\'') => {
                quote = Some(c);
                None
            }
            (None, '>') => Some(i),
            _ => None,
        });
        let image = match end {
            Some(end) => {
                let (root, content) = raw.split_at(end);
                let ns = if root
                    .split_ascii_whitespace()
                    .any(|token| token == "xmlns" || token.starts_with("xmlns="))
                {
                    ""
                } else {
                    r#" xmlns="http://www.w3.org/2000/svg""#
                };
                format!("{root}{ns}><style>{STYLE}</style>{}", &content[1..])
            }
            None => raw.to_owned(),
        };
        // Image mode isolates SVG from the page, including SVG content this validator doesn't recognize.
        format!("data:image/svg+xml,{}", url_encode(&image))
    }
}

async fn detail(
    State(adapter): State<Adapter>,
    Path(id): Path<String>,
    Query(query): Query<ItemQuery>,
) -> Result<Response, WebError> {
    read(adapter, move |adapter| {
        page(DetailPage {
            detail: get_detail(adapter, &id, &query)?,
            query,
        })
    })
    .await
}

#[derive(Template)]
#[template(path = "groups.html")]
struct GroupsPage {
    overview: ReviewOverview,
    groups: Vec<ReviewGroup>,
}

impl GroupsPage {
    fn item_href(&self, id: &str) -> String {
        item_href(id, &ItemQuery::default())
    }
}

async fn groups(State(adapter): State<Adapter>) -> Result<Response, WebError> {
    read(adapter, |adapter| {
        let overview = adapter.overview()?;
        if !overview.has_groups {
            return Err(WebError::NotFound);
        }
        page(GroupsPage {
            overview,
            groups: adapter.list_groups()?,
        })
    })
    .await
}

fn json<T: serde::Serialize>(value: T) -> Response {
    (
        [
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        Json(value),
    )
        .into_response()
}

async fn api_overview(State(adapter): State<Adapter>) -> Result<Response, WebError> {
    read(adapter, |adapter| Ok(json(adapter.overview()?))).await
}

async fn api_items(
    State(adapter): State<Adapter>,
    Query(query): Query<ItemQuery>,
) -> Result<Response, WebError> {
    read(adapter, move |adapter| {
        Ok(json(adapter.list_items(&query)?))
    })
    .await
}

async fn api_detail(
    State(adapter): State<Adapter>,
    Path(id): Path<String>,
    Query(query): Query<ItemQuery>,
) -> Result<Response, WebError> {
    read(adapter, move |adapter| {
        Ok(json(get_detail(adapter, &id, &query)?))
    })
    .await
}

async fn api_groups(State(adapter): State<Adapter>) -> Result<Response, WebError> {
    read(adapter, |adapter| Ok(json(adapter.list_groups()?))).await
}

fn get_detail(
    adapter: &dyn ReviewAdapter,
    segment: &str,
    query: &ItemQuery,
) -> Result<ReviewItemDetail, WebError> {
    let id = match segment {
        "~" | "~." | "~.." => &segment[1..],
        s if s.starts_with("~~") => &s[1..],
        s => s,
    };
    adapter.item_detail(id, query)?.ok_or(WebError::NotFound)
}

fn href(path: &str, query: &ItemQuery) -> String {
    let query = query.to_query_string();
    if query.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{query}")
    }
}

fn item_href(id: &str, query: &ItemQuery) -> String {
    // Browsers normalize dot segments even when percent-encoded.
    let prefix = if matches!(id, "" | "." | "..") || id.starts_with('~') {
        "~"
    } else {
        ""
    };
    href(&format!("/items/{prefix}{}", url_encode(id)), query)
}
