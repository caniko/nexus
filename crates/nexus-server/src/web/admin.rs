use super::{
    App, Error, ErrorPage, Result, login_url,
    public::{ReviewSummary, subject_label},
    render,
};
use crate::{
    auth::{Browser, TakenPending, sanitize_explicit_return_to, sanitize_return_to, token_matches},
    db::{
        Action, AdminEntryQuery, AdminPage, AdminTokenQuery, Entry, Principal, PublicationApproval,
        Token,
        admin::{timestamp, token_list, token_state, token_timestamp},
    },
    live::{Development, LiveValue, ShipState},
};
use askama::Template;
use axum::{
    Form,
    extract::{FromRequest, OriginalUri, Path, Query, Request, State},
    http::{HeaderMap, Method, StatusCode, header},
    middleware::Next,
    response::{Html, IntoResponse, Redirect, Response},
};
use nexus_core::{TrackConfig, TrackKind, bundle::valid_sha, canonical_json_bytes, now, sha256};
#[cfg(feature = "brick-disclosure")]
use nexus_core::{feedback::FeedbackRecord, parse_json};
use serde::Deserialize;
use std::collections::BTreeMap;
#[cfg(feature = "brick-disclosure")]
use std::collections::BTreeSet;
use std::time::Duration;
use tokio::time::{Instant, timeout_at};

async fn session(app: &App, headers: &HeaderMap) -> Result<Browser> {
    app.auth()?
        .browser(headers)
        .await?
        .ok_or(Error::Unauthorized)
}

async fn reviewer(app: &App, headers: &HeaderMap) -> Result<Browser> {
    let browser = session(app, headers).await?;
    if !browser.reviewer() {
        return Err(Error::Forbidden);
    }
    Ok(browser)
}

#[derive(Deserialize)]
pub(super) struct Callback {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct LoginQuery {
    next: Option<String>,
}

pub async fn login(
    State(app): State<App>,
    headers: HeaderMap,
    Query(q): Query<LoginQuery>,
) -> Result<Response> {
    let auth = app.auth()?;
    let explicit = sanitize_explicit_return_to(q.next.as_deref());
    let return_to = explicit.clone().unwrap_or_else(|| "/".to_owned());
    if let Ok(Some(browser)) = auth.browser(&headers).await {
        let target = explicit.unwrap_or_else(|| browser.default_landing().to_owned());
        return Ok(Redirect::to(&target).into_response());
    }
    let (url, binding) = match auth
        .begin(&headers, return_to.clone(), explicit.is_some())
        .await
    {
        Ok(login) => login,
        Err(Error::Unavailable) => {
            let (status, message) = Error::Unavailable.status_and_message();
            return sign_in_error(&app, "/auth/login", status, message, &return_to);
        }
        Err(error) => return Err(error),
    };
    Ok(([(header::SET_COOKIE, binding)], Redirect::to(url.as_str())).into_response())
}

fn sign_in_error(
    app: &App,
    path: &str,
    status: StatusCode,
    message: &'static str,
    return_to: &str,
) -> Result<Response> {
    let retry_url = login_url(return_to);
    let title = "Sign-in failed";
    let mut page = app.page("error", path, title, message).private(true);
    page.sign_in_url = retry_url.clone();
    let html = render(ErrorPage {
        page,
        title,
        message,
        action: "Try signing in again",
        action_url: retry_url,
    })?;
    Ok((status, html).into_response())
}

pub async fn callback(
    State(app): State<App>,
    headers: HeaderMap,
    Query(q): Query<Callback>,
) -> Result<Response> {
    let auth = app.auth()?;
    let taken = auth.take_login(&headers, q.state.as_deref()).await;
    let code = q
        .code
        .as_deref()
        .filter(|code| !code.is_empty() && code.len() <= 4096);
    let (clear_binding, mut response) = match (q.error.as_deref(), code, taken) {
        (None, Some(code), TakenPending::Live(pending)) => {
            let response = match auth.callback(&headers, code, &pending).await {
                Ok((session_cookie, landing)) => (
                    [(header::SET_COOKIE, session_cookie)],
                    Redirect::to(&landing),
                )
                    .into_response(),
                Err(error) => {
                    let (status, message) = match error {
                        Error::Unauthorized => {
                            (StatusCode::UNAUTHORIZED, "Sign-in could not be completed.")
                        }
                        _ => error.status_and_message(),
                    };
                    sign_in_error(&app, "/auth/callback", status, message, pending.return_to())?
                }
            };
            (true, response)
        }
        (error, _, taken) => {
            let (status, message) = if error == Some("access_denied") {
                (StatusCode::FORBIDDEN, "Sign-in was denied.")
            } else {
                (StatusCode::UNAUTHORIZED, "Sign-in could not be completed.")
            };
            let (clear_binding, return_to) = match &taken {
                TakenPending::Live(pending) => (true, pending.return_to()),
                TakenPending::Expired => (true, "/"),
                TakenPending::Missing => (false, "/"),
            };
            (
                clear_binding,
                sign_in_error(&app, "/auth/callback", status, message, return_to)?,
            )
        }
    };
    if clear_binding {
        response
            .headers_mut()
            .append(header::SET_COOKIE, auth.clear_binding());
    }
    Ok(response)
}

#[derive(Deserialize)]
pub(super) struct Csrf {
    #[serde(default)]
    csrf: String,
}

#[derive(Deserialize)]
pub(super) struct AdminForm {
    #[serde(default)]
    csrf: String,
    return_to: Option<String>,
}

#[derive(Template)]
#[template(path = "logout.html")]
struct Logout<'a> {
    page: super::Page<'a>,
    csrf: String,
}

pub async fn logout_page(State(app): State<App>, headers: HeaderMap) -> Result<Response> {
    let Some(browser) = app.auth()?.browser(&headers).await? else {
        return Ok(Redirect::to("/").into_response());
    };
    Ok(render(Logout {
        page: app
            .page(
                "logout",
                "/auth/logout",
                "Sign out",
                "Sign out of this browser session.",
            )
            .with_session(Some(&browser))
            .private(true),
        csrf: browser.session.csrf,
    })?
    .into_response())
}

pub async fn logout(State(app): State<App>, request: Request) -> Result<Response> {
    let auth = app.auth()?;
    let clear = match auth.browser(request.headers()).await? {
        Some(browser) => {
            let Form(form) = match Form::<Csrf>::from_request(request, &app).await {
                Ok(form) => form,
                Err(rejection) => return Ok(rejection.into_response()),
            };
            browser.csrf(&form.csrf)?;
            app.store.delete_session(&browser.session.id).await?;
            true
        }
        None => auth.has_session_cookie(request.headers()),
    };
    let mut response = Redirect::to("/").into_response();
    if clear {
        response
            .headers_mut()
            .insert(header::SET_COOKIE, auth.clear_session());
    }
    Ok(response)
}

const SESSIONS: &str = "/auth/sessions";

#[derive(Template)]
#[template(path = "sessions.html")]
struct Sessions<'a> {
    page: super::Page<'a>,
    csrf: &'a str,
    rows: Vec<SessionRow>,
    has_others: bool,
}

struct SessionRow {
    expires: String,
    selector: Option<String>,
}

pub async fn sessions_page(State(app): State<App>, headers: HeaderMap) -> Result<Response> {
    let browser = session(&app, &headers).await?;
    let auth = app.auth()?;
    let current = &browser.session.id;
    let mut sessions = app
        .store
        .list_sessions(&browser.principal.id, now())
        .await?;
    if let Some(position) = sessions.iter().position(|s| s.id == *current) {
        sessions[..=position].rotate_right(1);
    }
    let rows: Vec<_> = sessions
        .into_iter()
        .map(|s| SessionRow {
            expires: timestamp(s.expires_at),
            selector: (s.id != *current).then(|| auth.session_selector(current, &s.id)),
        })
        .collect();
    let has_others = rows.iter().any(|row| row.selector.is_some());
    Ok(render(Sessions {
        page: app
            .page(
                "sessions",
                SESSIONS,
                "Sessions",
                "Manage your browser sessions.",
            )
            .with_session(Some(&browser))
            .private(true),
        csrf: &browser.session.csrf,
        rows,
        has_others,
    })?
    .into_response())
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct RevokeSession {
    csrf: String,
    selector: String,
}

pub async fn revoke_session(State(app): State<App>, request: Request) -> Result<Response> {
    let browser = session(&app, request.headers()).await?;
    let Form(form) = match Form::<RevokeSession>::from_request(request, &app).await {
        Ok(form) => form,
        Err(rejection) => return Ok(rejection.into_response()),
    };
    browser.csrf(&form.csrf)?;
    let auth = app.auth()?;
    let principal = &browser.principal.id;
    let current = &browser.session.id;
    let sessions = app.store.list_sessions(principal, now()).await?;
    if let Some(target) = sessions.iter().find(|s| {
        s.id != *current && token_matches(&form.selector, &auth.session_selector(current, &s.id))
    }) && app
        .store
        .delete_other_session(principal, current, &target.id, now())
        .await?
    {
        return Ok(Redirect::to(SESSIONS).into_response());
    }
    admin_action_error(&app, &browser, Error::NotFound, SESSIONS, None)
}

pub async fn revoke_other_sessions(State(app): State<App>, request: Request) -> Result<Response> {
    let browser = session(&app, request.headers()).await?;
    let Form(form) = match Form::<Csrf>::from_request(request, &app).await {
        Ok(form) => form,
        Err(rejection) => return Ok(rejection.into_response()),
    };
    browser.csrf(&form.csrf)?;
    app.store
        .delete_other_sessions(&browser.principal.id, &browser.session.id)
        .await?;
    Ok(Redirect::to(SESSIONS).into_response())
}

#[derive(Template)]
#[template(path = "admin.html")]
struct Dashboard<'a> {
    page: super::Page<'a>,
    csrf: String,
    admin: bool,
    principal_id: String,
    reviews: Vec<ReviewRow>,
    audits: Vec<Entry>,
    track_links: Vec<TrackLink<'a>>,
    track_selected: bool,
    path: String,
    return_to: String,
    state: &'a str,
    q: &'a str,
    clear_search: String,
    state_links: Vec<FilterLink<'static>>,
    reviews_pager: Pagination,
    audits_pager: Pagination,
    principals_pager: Pagination,
    show_reviews: bool,
    show_audits: bool,
    show_disclosure: bool,
    disclosure_tracks: Vec<&'a TrackConfig>,
    disclosure: Vec<Disclosure>,
    metadata: Vec<(String, String, String, String)>,
    principals: Vec<Principal>,
    show_live: bool,
    live_values: Vec<LiveValue>,
    developments: Vec<Development>,
    ship_states: Vec<ShipState>,
}

struct FilterLink<'a> {
    label: &'a str,
    url: String,
    active: bool,
}

struct TrackLink<'a> {
    link: FilterLink<'a>,
    live: bool,
}

struct ReviewRow {
    entry: Entry,
    summary: ReviewSummary,
    label: &'static str,
    metadata_sha: String,
    hold_active: bool,
}

struct Disclosure {
    id: String,
    status: String,
    bucket: &'static str,
    reminder_due: String,
    eligible: String,
    raw_doc: String,
}

const STATES: &[&str] = &["pending", "accepted", "published", "rejected"];
const ADMIN_PAGE_SIZE: usize = 50;
const MAX_SEARCH_BYTES: usize = 200;
const DASHBOARD_CURSORS: [&str; 3] = ["reviews_page", "audits_page", "principals_page"];
const CONSOLE: &str = "/admin";
const TOKENS: &str = "/admin/tokens";

#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct DashboardQuery {
    state: String,
    q: String,
    reviews_page: u32,
    audits_page: u32,
    principals_page: u32,
}

fn search_query(raw: &str) -> Result<&str> {
    let q = raw.trim();
    if q.len() > MAX_SEARCH_BYTES {
        return Err(Error::Bad("search query is too long"));
    }
    Ok(q)
}

fn list_url(
    path: &str,
    state: &str,
    q: &str,
    cursors: impl IntoIterator<Item = (&'static str, u32)>,
) -> String {
    let mut params = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in [("state", state), ("q", q)] {
        if !value.is_empty() {
            params.append_pair(key, value);
        }
    }
    for (key, page) in cursors {
        if page != 0 {
            params.append_pair(key, &page.to_string());
        }
    }
    let params = params.finish();
    if params.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{params}")
    }
}

struct Pagination {
    previous: Option<String>,
    next: Option<String>,
}

fn pagination(has_next: bool, page: u32, url: impl Fn(u32) -> String) -> Pagination {
    let previous = page.checked_sub(1).map(&url);
    let next = has_next.then(|| page.checked_add(1).map(url)).flatten();
    Pagination { previous, next }
}

fn sanitize_admin_return_to(raw: Option<&str>, fallback: &str) -> String {
    let path = sanitize_return_to(raw);
    let allowed = |p: &str| {
        if fallback == TOKENS {
            p == TOKENS
        } else {
            p == CONSOLE
                || p.strip_prefix("/admin/")
                    .is_some_and(|seg| !seg.is_empty() && !seg.contains('/'))
        }
    };
    let raw_path = path.split(['?', '#']).next().unwrap_or_default();
    if allowed(raw_path)
        && url::Url::parse(&format!("https://nexus.invalid{path}"))
            .is_ok_and(|url| allowed(url.path()))
    {
        path
    } else {
        fallback.to_owned()
    }
}

fn action_error_page(
    app: &App,
    browser: &Browser,
    status: StatusCode,
    message: &'static str,
    fallback: &str,
    return_to: Option<&str>,
) -> Result<Response> {
    let title = status.canonical_reason().unwrap_or("Request failed");
    let action = match fallback {
        TOKENS => "Back to workload tokens",
        SESSIONS => "Back to sessions",
        _ => "Back to reviewer console",
    };
    let html = render(ErrorPage {
        page: app
            .page("error", fallback, title, message)
            .with_session(Some(browser))
            .private(true),
        title,
        message,
        action,
        action_url: sanitize_admin_return_to(return_to, fallback),
    })?;
    Ok((status, html).into_response())
}

fn admin_action_error(
    app: &App,
    browser: &Browser,
    error: Error,
    fallback: &str,
    return_to: Option<&str>,
) -> Result<Response> {
    if matches!(error, Error::Unauthorized | Error::Forbidden) {
        return Err(error);
    }
    let (status, message) = error.status_and_message();
    action_error_page(app, browser, status, message, fallback, return_to)
}

fn finish_action(
    app: &App,
    browser: &Browser,
    result: Result<()>,
    fallback: &str,
    return_to: Option<&str>,
) -> Result<Response> {
    match result {
        Ok(()) => Ok(Redirect::to(&sanitize_admin_return_to(return_to, fallback)).into_response()),
        Err(error) => admin_action_error(app, browser, error, fallback, return_to),
    }
}

pub(super) async fn require_login(
    State(app): State<App>,
    OriginalUri(uri): OriginalUri,
    request: Request,
    next: Next,
) -> Result<Response> {
    let path = uri.path();
    let protected = path == "/admin"
        || path.starts_with("/admin/")
        || path == "/pilots"
        || path.starts_with("/pilots/")
        || path == "/phemus/pilot"
        || path.starts_with("/phemus/pilot/");
    if request.method() != Method::GET || !protected {
        return Ok(next.run(request).await);
    }
    let auth = app.auth()?;
    let headers = request.headers();
    if auth.browser(headers).await?.is_some() {
        return Ok(next.run(request).await);
    }
    let return_to = uri.path_and_query().map_or(path, |path| path.as_str());
    let mut response = Redirect::to(&login_url(return_to)).into_response();
    if auth.has_session_cookie(headers) {
        response
            .headers_mut()
            .insert(header::SET_COOKIE, auth.clear_session());
    }
    Ok(response)
}

pub async fn index(
    State(app): State<App>,
    Query(query): Query<DashboardQuery>,
    headers: HeaderMap,
) -> Result<Response> {
    dashboard(&app, &headers, None, query).await
}

pub async fn track_index(
    State(app): State<App>,
    Path(slug): Path<String>,
    Query(query): Query<DashboardQuery>,
    headers: HeaderMap,
) -> Result<Response> {
    dashboard(&app, &headers, Some(&slug), query).await
}

async fn dashboard(
    app: &App,
    headers: &HeaderMap,
    slug: Option<&str>,
    query: DashboardQuery,
) -> Result<Response> {
    let browser = reviewer(app, headers).await?;
    let selected = slug.map(|slug| app.track(slug)).transpose()?;
    let tracks: Vec<_> = app.config().tracks.iter().filter(|t| t.enabled).collect();
    let state = query.state.as_str();
    if !state.is_empty() && !STATES.contains(&state) {
        return Err(Error::Bad("invalid moderation state"));
    }
    let q = search_query(&query.q)?;
    let term = q.to_lowercase();
    let effective_state = if selected.is_some_and(|track| track.kind == TrackKind::LiveFeed) {
        ""
    } else {
        state
    };
    let path = selected.map_or_else(|| CONSOLE.into(), |track| format!("{CONSOLE}/{}", track.id));
    let pages = [query.reviews_page, query.audits_page, query.principals_page];
    let dashboard_url = |pages: [u32; 3]| {
        list_url(
            &path,
            effective_state,
            q,
            DASHBOARD_CURSORS.into_iter().zip(pages),
        )
    };
    let return_to = dashboard_url(pages);
    let page_url = |list: usize| {
        move |page| {
            let mut pages = pages;
            pages[list] = page;
            dashboard_url(pages)
        }
    };
    let clear_search = list_url(&path, effective_state, "", []);
    let state_links = std::iter::once(("All states", ""))
        .chain(STATES.iter().map(|&state| (state, state)))
        .map(|(label, filter)| FilterLink {
            label,
            url: list_url(&path, filter, q, []),
            active: filter == effective_state,
        })
        .collect();
    let track_links = std::iter::once(TrackLink {
        link: FilterLink {
            label: "All tracks",
            url: list_url(CONSOLE, effective_state, q, []),
            active: selected.is_none(),
        },
        live: false,
    })
    .chain(tracks.iter().map(|track| {
        let live = track.kind == TrackKind::LiveFeed;
        TrackLink {
            link: FilterLink {
                label: &track.title,
                url: list_url(
                    &format!("{CONSOLE}/{}", track.id),
                    if live { "" } else { effective_state },
                    q,
                    [],
                ),
                active: selected.is_some_and(|active| active.id == track.id),
            },
            live,
        }
    }))
    .collect();
    let mut review_tracks = Vec::new();
    let mut audit_tracks = Vec::new();
    let mut disclosure_tracks = Vec::new();
    let mut show_live = false;
    #[allow(unused_mut)]
    let mut disclosure = Vec::new();
    #[cfg(feature = "brick-disclosure")]
    let mut held = BTreeSet::new();
    #[cfg(feature = "brick-disclosure")]
    let checked_at = now();
    for track in tracks
        .iter()
        .copied()
        .filter(|t| selected.is_none_or(|s| s.id == t.id))
    {
        match track.kind {
            TrackKind::LiveFeed => {
                show_live = true;
                continue;
            }
            TrackKind::Audit if cfg!(feature = "brick-audit") => {
                audit_tracks.push(track.id.as_str())
            }
            TrackKind::Audit => continue,
            TrackKind::Dandi | TrackKind::SubjectReview => review_tracks.push(track.id.as_str()),
        }
        if cfg!(feature = "brick-disclosure") && track.disclosure {
            disclosure_tracks.push(track);
        }
        #[cfg(feature = "brick-disclosure")]
        if track.disclosure {
            for doc in app.store.feedback(track, None, false).await? {
                let (record, timers) = FeedbackRecord::validate(&doc, checked_at)?;
                let status = doc["status"].as_str();
                if crate::db::active_hold(status, timers, checked_at) {
                    held.extend(
                        record
                            .subject
                            .review_ids
                            .iter()
                            .map(|id| (track.id.clone(), record.subject_id.clone(), id.clone())),
                    );
                }
                disclosure.push(Disclosure {
                    id: format!("{}/{}", track.id, record.feedback_id),
                    status: status.unwrap_or("").to_owned(),
                    bucket: record.bucket(timers, checked_at),
                    reminder_due: timers.due.map(timestamp).unwrap_or_else(|| "N/A".into()),
                    eligible: timers
                        .eligible
                        .map(timestamp)
                        .unwrap_or_else(|| "N/A".into()),
                    raw_doc: serde_json::to_string_pretty(&doc).map_err(Error::internal)?,
                });
            }
        }
    }
    let entry_query = |track_ids, page| AdminEntryQuery {
        track_ids,
        q: &term,
        state: effective_state,
        page,
        page_size: ADMIN_PAGE_SIZE,
    };
    let show_reviews = !review_tracks.is_empty();
    let show_audits = !audit_tracks.is_empty();
    let reviews = if show_reviews {
        app.store
            .admin_review_page(&entry_query(&review_tracks, pages[0]))
            .await?
    } else {
        AdminPage::default()
    };
    let audits = if show_audits {
        app.store
            .admin_audit_page(&entry_query(&audit_tracks, pages[1]))
            .await?
    } else {
        AdminPage::default()
    };
    let principals = if browser.admin {
        app.store
            .admin_principal_page(&term, pages[2], ADMIN_PAGE_SIZE)
            .await?
    } else {
        AdminPage::default()
    };
    let reviews_pager = pagination(reviews.has_next, pages[0], page_url(0));
    let audits_pager = pagination(audits.has_next, pages[1], page_url(1));
    let principals_pager = pagination(principals.has_next, pages[2], page_url(2));
    let (live_values, developments) =
        if let Some(track) = selected.filter(|track| track.kind == TrackKind::LiveFeed) {
            let live = app.live()?;
            let ids = [track.id.clone()];
            tokio::try_join!(
                live.read_values(&ids, None, None, false),
                live.read_developments(&ids, None, 50, false),
            )?
        } else {
            (vec![], vec![])
        };
    let mut ship_states = Vec::new();
    for target in &app.config.ship_targets {
        if selected.is_none_or(|track| target.tracks.contains(&track.id)) {
            ship_states.push(app.live()?.ship_state(&target.id).await?);
        }
    }
    ship_states.sort_unstable_by(|a, b| a.target_id.cmp(&b.target_id));
    let mut metadata = BTreeMap::new();
    for review in &reviews.rows {
        if let Some(id) = &review.dandiset_id
            && !metadata.contains_key(&(review.track_id.clone(), id.clone()))
        {
            let revision = app
                .store
                .metadata(app.track(&review.track_id)?, id, false)
                .await?
                .map(|doc| -> Result<_> {
                    let bytes = canonical_json_bytes(&doc)?;
                    Ok((
                        sha256(&bytes),
                        String::from_utf8(bytes).map_err(Error::internal)?,
                    ))
                })
                .transpose()?;
            metadata.insert((review.track_id.clone(), id.clone()), revision);
        }
    }
    let reviews = reviews
        .rows
        .into_iter()
        .map(|entry| -> Result<_> {
            let track = app.track(&entry.track_id)?;
            let metadata_sha = entry
                .dandiset_id
                .as_ref()
                .and_then(|id| metadata.get(&(entry.track_id.clone(), id.clone())))
                .and_then(Option::as_ref)
                .map(|(sha, _)| sha.clone())
                .unwrap_or_default();
            #[cfg(feature = "brick-disclosure")]
            let hold_active = entry.dandiset_id.as_ref().is_some_and(|subject| {
                held.contains(&(entry.track_id.clone(), subject.clone(), entry.id.clone()))
            });
            #[cfg(not(feature = "brick-disclosure"))]
            let hold_active = false;
            Ok(ReviewRow {
                summary: ReviewSummary::new(track, &entry),
                label: subject_label(track),
                entry,
                metadata_sha,
                hold_active,
            })
        })
        .collect::<Result<_>>()?;
    Ok(render(Dashboard {
        page: app
            .page(
                "admin",
                &path,
                "Reviewer console",
                "Review queued records and manage publication.",
            )
            .with_session(Some(&browser))
            .private(true),
        csrf: browser.session.csrf,
        admin: browser.admin,
        principals: principals.rows,
        principal_id: browser.principal.id,
        reviews,
        audits: audits.rows,
        track_links,
        track_selected: selected.is_some(),
        path,
        return_to,
        state: effective_state,
        q,
        clear_search,
        state_links,
        reviews_pager,
        audits_pager,
        principals_pager,
        show_reviews,
        show_audits,
        show_disclosure: cfg!(feature = "brick-disclosure") && show_reviews,
        disclosure_tracks,
        disclosure,
        show_live,
        live_values,
        developments,
        ship_states,
        metadata: metadata
            .into_iter()
            .filter_map(|((track, id), revision)| revision.map(|(sha, doc)| (track, id, sha, doc)))
            .collect(),
    })?
    .into_response())
}

#[derive(Deserialize)]
pub(super) struct Moderation {
    #[serde(default)]
    csrf: String,
    action: Action,
    dandiset_meta_sha256: Option<String>,
    #[serde(default)]
    override_hold: bool,
    override_reason: Option<String>,
    return_to: Option<String>,
}

async fn moderate(
    app: &App,
    id: &str,
    browser: &Browser,
    form: &Moderation,
    track: &TrackConfig,
) -> Result<()> {
    if !valid_sha(id) {
        return Err(Error::NotFound);
    }
    let digest = form
        .dandiset_meta_sha256
        .as_deref()
        .filter(|value| !value.is_empty());
    if digest.is_some_and(|value| !valid_sha(value)) {
        return Err(Error::Bad("invalid metadata digest"));
    }
    let override_by = if form.override_hold {
        if !browser.admin || !track.disclosure || !matches!(form.action, Action::Publish) {
            return Err(Error::Forbidden);
        }
        let reason = form
            .override_reason
            .as_deref()
            .map(str::trim)
            .filter(|reason| !reason.is_empty() && !reason.contains('\0'))
            .ok_or(Error::Conflict)?;
        Some(reason)
    } else {
        None
    };
    let origin = crate::live::origin(&app.config().site.public_origin).expect("validated origin");
    app.store
        .moderate(
            browser.credential(),
            track,
            id,
            form.action,
            now(),
            PublicationApproval {
                dandiset_meta_sha256: digest,
                hold_override: override_by,
                live_origin: Some(&origin),
            },
        )
        .await?;
    if matches!(form.action, Action::Publish | Action::Unpublish) {
        app.refresh_highlights_after_write().await;
    }
    Ok(())
}

async fn moderate_response(
    app: &App,
    id: &str,
    browser: Browser,
    form: Moderation,
    track: Result<&TrackConfig>,
) -> Result<Response> {
    browser.csrf(&form.csrf)?;
    let result = match track {
        Ok(track) => moderate(app, id, &browser, &form, track).await,
        Err(error) => Err(error),
    };
    finish_action(app, &browser, result, CONSOLE, form.return_to.as_deref())
}

pub async fn review_state(
    State(app): State<App>,
    Path((slug, id)): Path<(String, String)>,
    headers: HeaderMap,
    Form(form): Form<Moderation>,
) -> Result<Response> {
    let browser = reviewer(&app, &headers).await?;
    moderate_response(&app, &id, browser, form, app.review_track(&slug)).await
}

pub async fn audit_state(
    State(app): State<App>,
    Path((slug, id)): Path<(String, String)>,
    headers: HeaderMap,
    Form(form): Form<Moderation>,
) -> Result<Response> {
    let browser = reviewer(&app, &headers).await?;
    moderate_response(
        &app,
        &id,
        browser,
        form,
        app.kind_track(&slug, TrackKind::Audit),
    )
    .await
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BulkKind {
    Review,
    Audit,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BulkAction {
    Accept,
    Reject,
    Unpublish,
}

struct BulkFailure {
    item: String,
    reason: &'static str,
}

const BULK_DEADLINE: Duration = Duration::from_secs(60);
const BULK_REFRESH_GRACE: Duration = Duration::from_secs(5);

#[derive(Template)]
#[template(path = "bulk-result.html")]
struct BulkResult<'a> {
    page: super::Page<'a>,
    succeeded: Vec<String>,
    uncertain: Option<BulkFailure>,
    failed: Vec<BulkFailure>,
    not_attempted: Vec<String>,
    return_to: String,
}

pub async fn moderation_bulk(State(app): State<App>, request: Request) -> Result<Response> {
    let batch_deadline = Instant::now() + BULK_DEADLINE;
    let browser = reviewer(&app, request.headers()).await?;
    let body = axum::body::to_bytes(request.into_body(), 64 * 1024)
        .await
        .map_err(|_| Error::TooLarge)?;

    let mut csrf: Option<String> = None;
    let mut return_to: Option<String> = None;
    let mut kind_raw: Option<String> = None;
    let mut action_raw: Option<String> = None;
    let mut raw_items: Vec<String> = Vec::new();

    for (key, value) in url::form_urlencoded::parse(&body) {
        match key.as_ref() {
            "csrf" => csrf = Some(value.into_owned()),
            "return_to" => return_to = Some(value.into_owned()),
            "kind" => kind_raw = Some(value.into_owned()),
            "action" => action_raw = Some(value.into_owned()),
            "item" => raw_items.push(value.into_owned()),
            _ => {}
        }
    }

    browser.csrf(csrf.as_deref().unwrap_or(""))?;
    let return_to_ref = return_to.as_deref();

    let kind = match kind_raw.as_deref() {
        Some("review") => BulkKind::Review,
        Some("audit") => BulkKind::Audit,
        _ => {
            return admin_action_error(
                &app,
                &browser,
                Error::Bad("invalid bulk moderation kind"),
                CONSOLE,
                return_to_ref,
            );
        }
    };

    let action = match action_raw.as_deref() {
        Some("accept") => BulkAction::Accept,
        Some("reject") => BulkAction::Reject,
        Some("unpublish") => BulkAction::Unpublish,
        _ => {
            return admin_action_error(
                &app,
                &browser,
                Error::Bad("invalid bulk moderation action"),
                CONSOLE,
                return_to_ref,
            );
        }
    };

    if kind == BulkKind::Audit && action != BulkAction::Unpublish {
        return admin_action_error(
            &app,
            &browser,
            Error::Bad("audits only support bulk unpublish"),
            CONSOLE,
            return_to_ref,
        );
    }

    if raw_items.is_empty() {
        return admin_action_error(
            &app,
            &browser,
            Error::Bad("select at least one item"),
            CONSOLE,
            return_to_ref,
        );
    }
    if raw_items.len() > ADMIN_PAGE_SIZE {
        return admin_action_error(
            &app,
            &browser,
            Error::Bad("too many items selected"),
            CONSOLE,
            return_to_ref,
        );
    }

    let mut seen = std::collections::HashSet::new();
    let mut targets: Vec<(&TrackConfig, String)> = Vec::with_capacity(raw_items.len());
    for raw in &raw_items {
        let Some((track_id, id)) = raw.split_once(':') else {
            return admin_action_error(
                &app,
                &browser,
                Error::Bad("malformed bulk item"),
                CONSOLE,
                return_to_ref,
            );
        };
        if !valid_sha(id) {
            return admin_action_error(
                &app,
                &browser,
                Error::Bad("invalid item digest"),
                CONSOLE,
                return_to_ref,
            );
        }
        let track = match kind {
            BulkKind::Review => app.review_track(track_id),
            BulkKind::Audit => app.kind_track(track_id, TrackKind::Audit),
        };
        let Ok(track) = track else {
            return admin_action_error(
                &app,
                &browser,
                Error::Bad("invalid track for bulk moderation"),
                CONSOLE,
                return_to_ref,
            );
        };
        if seen.insert((track.id.as_str(), id)) {
            targets.push((track, id.to_owned()));
        }
    }

    let store_action = match action {
        BulkAction::Accept => Action::Accept,
        BulkAction::Reject => Action::Reject,
        BulkAction::Unpublish => Action::Unpublish,
    };
    let origin = crate::live::origin(&app.config().site.public_origin).expect("validated origin");

    let mut succeeded = Vec::new();
    let mut uncertain = None;
    let mut failed = Vec::new();
    let mut not_attempted = Vec::new();
    let mut any_unpublish_succeeded = false;
    let mut first_error_status: Option<StatusCode> = None;
    let mut terminating_status = None;

    for (idx, (track, id)) in targets.iter().enumerate() {
        if Instant::now() >= batch_deadline {
            terminating_status = Some(StatusCode::GATEWAY_TIMEOUT);
            not_attempted.extend(
                targets[idx..]
                    .iter()
                    .map(|(track, id)| format!("{}:{id}", track.id)),
            );
            break;
        }
        let label = format!("{}:{}", track.id, id);
        let result = timeout_at(
            batch_deadline,
            app.store.moderate(
                browser.credential(),
                track,
                id,
                store_action,
                now(),
                PublicationApproval {
                    dandiset_meta_sha256: None,
                    hold_override: None,
                    live_origin: Some(&origin),
                },
            ),
        )
        .await;
        match result {
            Ok(Ok(())) => {
                succeeded.push(label);
                if matches!(store_action, Action::Unpublish) {
                    any_unpublish_succeeded = true;
                }
            }
            Ok(Err(store_err)) => {
                let err: Error = store_err.into();
                let (status, reason) = err.status_and_message();
                if matches!(err, Error::Indeterminate) {
                    uncertain = Some(BulkFailure {
                        item: label,
                        reason,
                    });
                    terminating_status = Some(status);
                } else {
                    first_error_status.get_or_insert(status);
                    failed.push(BulkFailure {
                        item: label,
                        reason,
                    });
                    if status.is_server_error() {
                        terminating_status = Some(status);
                    }
                }
            }
            Err(_) => {
                uncertain = Some(BulkFailure {
                    item: label,
                    reason: "Timed out while waiting for the store; refresh the console before retrying.",
                });
                terminating_status = Some(StatusCode::GATEWAY_TIMEOUT);
            }
        }
        if terminating_status.is_some() {
            not_attempted.extend(
                targets[idx + 1..]
                    .iter()
                    .map(|(track, id)| format!("{}:{id}", track.id)),
            );
            break;
        }
    }

    if any_unpublish_succeeded {
        // The refresh task continues even if we stop waiting for it.
        let _ = timeout_at(
            batch_deadline + BULK_REFRESH_GRACE,
            app.refresh_highlights_after_write(),
        )
        .await;
    }

    let sanitized_return_to = sanitize_admin_return_to(return_to_ref, CONSOLE);
    if failed.is_empty() && terminating_status.is_none() {
        return Ok(Redirect::to(&sanitized_return_to).into_response());
    }

    let status = terminating_status.unwrap_or_else(|| {
        if succeeded.is_empty() {
            first_error_status.unwrap_or(StatusCode::CONFLICT)
        } else {
            StatusCode::OK
        }
    });
    let html = render(BulkResult {
        page: app
            .page(
                CONSOLE,
                "/admin/moderation/bulk",
                "Bulk moderation results",
                "Bulk moderation results",
            )
            .with_session(Some(&browser))
            .private(true),
        succeeded,
        uncertain,
        failed,
        not_attempted,
        return_to: sanitized_return_to,
    })?;
    Ok((status, html).into_response())
}

#[cfg(feature = "brick-disclosure")]
#[derive(Deserialize)]
pub(super) struct FeedbackForm {
    #[serde(default)]
    csrf: String,
    record: String,
    return_to: Option<String>,
}

#[cfg(feature = "brick-disclosure")]
#[derive(Template)]
#[template(path = "feedback-retry.html")]
struct FeedbackRetry<'a> {
    page: super::Page<'a>,
    message: &'static str,
    path: String,
    csrf: &'a str,
    return_to: String,
    record: &'a str,
}

#[cfg(feature = "brick-disclosure")]
async fn save_feedback(app: &App, browser: &Browser, track: &TrackConfig, raw: &str) -> Result<()> {
    let doc = parse_json(raw.as_bytes())?;
    if track.kind == TrackKind::Dandi && doc.get("dandiset_id").is_none() {
        return Err(Error::Bad("DANDI feedback requires dandiset_id"));
    }
    let (record, timers) = FeedbackRecord::validate(&doc, now())?;
    app.store
        .put_feedback(browser.credential(), track, record, timers, doc)
        .await?;
    Ok(())
}

#[cfg(feature = "brick-disclosure")]
pub async fn feedback(
    State(app): State<App>,
    Path(slug): Path<String>,
    request: Request,
) -> Result<Response> {
    let browser = reviewer(&app, request.headers()).await?;
    let Form(form) = match Form::<FeedbackForm>::from_request(request, &app).await {
        Ok(form) => form,
        Err(rejection) => return Ok(rejection.into_response()),
    };
    let return_to = form.return_to.as_deref();
    browser.csrf(&form.csrf)?;
    let track = match app.disclosure_track(&slug) {
        Ok(track) => track,
        Err(error) => return admin_action_error(&app, &browser, error, CONSOLE, return_to),
    };
    if let Err(error) = save_feedback(&app, &browser, track, &form.record).await {
        if !matches!(error, Error::Bad(_) | Error::Conflict | Error::TooLarge) {
            return admin_action_error(&app, &browser, error, CONSOLE, return_to);
        }
        let (status, message) = error.status_and_message();
        let html = render(FeedbackRetry {
            page: app
                .page("admin", CONSOLE, "Feedback was not saved", message)
                .with_session(Some(&browser))
                .private(true),
            message,
            path: format!("{CONSOLE}/{}/feedback", track.id),
            csrf: &browser.session.csrf,
            return_to: sanitize_admin_return_to(return_to, CONSOLE),
            record: &form.record,
        })?;
        return Ok((status, html).into_response());
    }
    if let Err(error) = app.project_live_track(track).await {
        let (status, _) = error.status_and_message();
        return action_error_page(
            &app,
            &browser,
            status,
            "Feedback was saved, but live track projection failed.",
            CONSOLE,
            return_to,
        );
    }
    app.refresh_highlights_after_write().await;
    finish_action(&app, &browser, Ok(()), CONSOLE, return_to)
}

fn principal_id(id: &str) -> Result<()> {
    if id.len() != 43
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
    {
        return Err(Error::NotFound);
    }
    Ok(())
}

#[derive(Deserialize)]
pub(super) struct DisableForm {
    #[serde(flatten)]
    action: AdminForm,
    #[serde(alias = "principal_id")]
    principal: String,
}

async fn disable_principal(
    app: App,
    headers: HeaderMap,
    id: String,
    form: AdminForm,
) -> Result<Response> {
    let browser = session(&app, &headers).await?;
    if !browser.admin {
        return Err(Error::Forbidden);
    }
    browser.csrf(&form.csrf)?;
    let result = async {
        principal_id(&id)?;
        if browser.principal.id == id {
            return Err(Error::Bad("cannot disable your own principal"));
        }
        app.store.disable(browser.credential(), &id, now()).await?;
        Ok(())
    }
    .await;
    finish_action(&app, &browser, result, CONSOLE, form.return_to.as_deref())
}

pub async fn disable(
    State(app): State<App>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Form(form): Form<AdminForm>,
) -> Result<Response> {
    disable_principal(app, headers, id, form).await
}

pub async fn disable_form(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<DisableForm>,
) -> Result<Response> {
    disable_principal(app, headers, form.principal, form.action).await
}

pub async fn enable(
    State(app): State<App>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Form(form): Form<AdminForm>,
) -> Result<Response> {
    let browser = session(&app, &headers).await?;
    if !browser.admin {
        return Err(Error::Forbidden);
    }
    browser.csrf(&form.csrf)?;
    let result = async {
        principal_id(&id)?;
        app.store
            .enable_principal(browser.credential(), &id)
            .await?;
        Ok(())
    }
    .await;
    finish_action(&app, &browser, result, CONSOLE, form.return_to.as_deref())
}

#[derive(Template)]
#[template(path = "tokens.html")]
struct Tokens<'a> {
    page: super::Page<'a>,
    csrf: String,
    tokens: Vec<TokenRow>,
    admin: bool,
    q: &'a str,
    return_to: String,
    previous: Option<String>,
    next: Option<String>,
}

struct TokenRow {
    id: String,
    name: Option<String>,
    scope: String,
    allow: String,
    tracks: String,
    expires: String,
    last_used: String,
    state: &'static str,
    owner: String,
    subject: String,
    managed: bool,
}

impl TokenRow {
    fn new(t: Token, owner_subject: Option<String>, now: i64) -> Self {
        let managed = t.is_managed();
        let state = token_state(&t, now);
        Self {
            id: t.id,
            name: t.managed_name,
            owner: t.principal_id,
            subject: owner_subject.unwrap_or_default(),
            managed,
            scope: token_list(Some(&t.scopes), " ").into_owned(),
            allow: token_list(t.subject_allowlist.as_deref(), ", ").into_owned(),
            tracks: token_list(t.track_scope.as_deref(), ", ").into_owned(),
            expires: token_timestamp(t.expires_at).into_owned(),
            last_used: token_timestamp(t.last_used_at).into_owned(),
            state,
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct TokensQuery {
    q: String,
    page: u32,
}

pub async fn tokens(
    State(app): State<App>,
    Query(query): Query<TokensQuery>,
    headers: HeaderMap,
) -> Result<Response> {
    let browser = reviewer(&app, &headers).await?;
    let q = search_query(&query.q)?;
    let term = q.to_lowercase();
    let now = now();
    let list = app
        .store
        .admin_token_page(&AdminTokenQuery {
            owner_filter: (!browser.admin).then_some(browser.principal.id.as_str()),
            q: &term,
            now,
            page: query.page,
            page_size: ADMIN_PAGE_SIZE,
        })
        .await?;
    let page_url = |page| list_url(TOKENS, "", q, [("page", page)]);
    let Pagination { previous, next } = pagination(list.has_next, query.page, page_url);
    Ok(render(Tokens {
        page: app
            .page(
                "admin",
                "/admin/tokens",
                "Workload tokens",
                "Manage upload tokens.",
            )
            .with_session(Some(&browser))
            .private(true),
        csrf: browser.session.csrf,
        tokens: list
            .rows
            .into_iter()
            .map(|(token, subject)| TokenRow::new(token, subject, now))
            .collect(),
        admin: browser.admin,
        q,
        return_to: page_url(query.page),
        previous,
        next,
    })?
    .into_response())
}

#[derive(Deserialize)]
pub(super) struct TokenForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    allowlist: String,
    #[serde(default)]
    track_scope: String,
    #[serde(default)]
    expiry_days: String,
    return_to: Option<String>,
}

#[derive(Template)]
#[template(path = "secret.html")]
struct Secret<'a> {
    page: super::Page<'a>,
    token: String,
}

pub async fn mint(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<TokenForm>,
) -> Result<Response> {
    let browser = reviewer(&app, &headers).await?;
    browser.csrf(&form.csrf)?;
    match mint_token(&app, &browser, &form).await {
        Ok(html) => Ok(html.into_response()),
        Err(error) => admin_action_error(&app, &browser, error, TOKENS, form.return_to.as_deref()),
    }
}

async fn mint_token(app: &App, browser: &Browser, form: &TokenForm) -> Result<Html<String>> {
    let parse = |raw: &str| {
        let mut items: Vec<_> = raw
            .split([',', ' ', '\n', '\r', '\t'])
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        items.sort_unstable();
        items.dedup();
        (!items.is_empty()).then_some(items)
    };
    let tracks = parse(&form.track_scope);
    let subjects = parse(&form.allowlist);
    for id in tracks.iter().flatten() {
        app.track(id)
            .map_err(|_| Error::Bad("unknown or disabled track"))?;
    }
    let expires = if form.expiry_days.trim().is_empty() {
        None
    } else {
        let days = form
            .expiry_days
            .trim()
            .parse::<i64>()
            .ok()
            .filter(|n| (1..=365).contains(n))
            .ok_or(Error::Bad("token expiry must be between 1 and 365 days"))?;
        Some(now() + days * 86400)
    };
    let token = app
        .auth()?
        .mint(browser.credential(), tracks, subjects, expires)
        .await?;
    render(Secret {
        page: app
            .page(
                "admin",
                "/admin/tokens",
                "New workload token",
                "Copy a newly issued upload token.",
            )
            .with_session(Some(browser))
            .private(true),
        token,
    })
}

pub async fn revoke(
    State(app): State<App>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Form(form): Form<AdminForm>,
) -> Result<Response> {
    let browser = reviewer(&app, &headers).await?;
    browser.csrf(&form.csrf)?;
    let result = async {
        if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::NotFound);
        }
        app.store
            .revoke_token(browser.credential(), &id, now(), browser.admin)
            .await?;
        Ok(())
    }
    .await;
    finish_action(&app, &browser, result, TOKENS, form.return_to.as_deref())
}
