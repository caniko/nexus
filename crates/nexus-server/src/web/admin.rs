use super::{
    App, Error, ErrorPage, Result, login_url,
    public::{ReviewSummary, subject_label},
    render,
};
use crate::{
    auth::{Browser, TakenPending, sanitize_return_to},
    db::{Action, Entry, Principal, PublicationApproval, Token},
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
    let return_to = sanitize_return_to(q.next.as_deref());
    if let Ok(Some(_)) = auth.browser(&headers).await {
        return Ok(Redirect::to(&return_to).into_response());
    }
    let (url, binding) = auth.begin(return_to).await?;
    Ok(([(header::SET_COOKIE, binding)], Redirect::to(url.as_str())).into_response())
}

fn callback_error(
    app: &App,
    status: StatusCode,
    message: &'static str,
    return_to: Option<&str>,
) -> Result<Response> {
    let retry_url = login_url(&sanitize_return_to(return_to));
    let title = "Sign-in failed";
    let mut page = app
        .page("error", "/auth/callback", title, message)
        .private(true);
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
                Ok(session_cookie) => (
                    [(header::SET_COOKIE, session_cookie)],
                    Redirect::to(&sanitize_return_to(Some(pending.return_to()))),
                )
                    .into_response(),
                Err(error) => {
                    let (status, message) = match error {
                        Error::Unauthorized => {
                            (StatusCode::UNAUTHORIZED, "Sign-in could not be completed.")
                        }
                        _ => error.status_and_message(),
                    };
                    callback_error(&app, status, message, Some(pending.return_to()))?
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
                TakenPending::Live(pending) => (true, Some(pending.return_to())),
                TakenPending::Expired => (true, None),
                TakenPending::Missing => (false, None),
            };
            (
                clear_binding,
                callback_error(&app, status, message, return_to)?,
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

#[derive(Template)]
#[template(path = "admin.html")]
struct Dashboard<'a> {
    page: super::Page<'a>,
    csrf: String,
    admin: bool,
    principal_id: String,
    reviews: Vec<ReviewRow>,
    audits: Vec<TimedEntry>,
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

struct TimedEntry {
    created_at: Option<chrono::DateTime<chrono::FixedOffset>>,
    entry: Entry,
}

impl From<Entry> for TimedEntry {
    fn from(entry: Entry) -> Self {
        let created_at = entry.document["created_at"]
            .as_str()
            .and_then(|at| chrono::DateTime::parse_from_rfc3339(at).ok());
        Self { created_at, entry }
    }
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

fn matches_search(term: &str, fields: &[&str]) -> bool {
    term.is_empty()
        || fields
            .iter()
            .any(|field| field.to_lowercase().contains(term))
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

fn paginate<T>(rows: &mut Vec<T>, page: u32, url: impl Fn(u32) -> String) -> Pagination {
    let start = (page as usize)
        .saturating_mul(ADMIN_PAGE_SIZE)
        .min(rows.len());
    let end = start.saturating_add(ADMIN_PAGE_SIZE);
    let has_next = rows.len() > end;
    rows.truncate(end);
    rows.drain(..start);
    let previous = page.checked_sub(1).map(&url);
    let next = has_next.then(|| page.checked_add(1).map(url)).flatten();
    Pagination { previous, next }
}

fn entry_state(entry: &Entry) -> &str {
    if entry.published_at.is_some() {
        "published"
    } else {
        &entry.state
    }
}

fn audit_label(entry: &Entry) -> &str {
    entry.document["title"].as_str().unwrap_or("Audit bundle")
}

fn principal_status(principal: &Principal) -> &'static str {
    if principal.disabled_at.is_some() {
        "Disabled"
    } else {
        "Active"
    }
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
    let action = if fallback == TOKENS {
        "Back to workload tokens"
    } else {
        "Back to reviewer console"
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
    if request.method() != Method::GET || !(path == "/admin" || path.starts_with("/admin/")) {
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
    let mut reviews = Vec::new();
    let mut audits = Vec::new();
    let mut show_reviews = false;
    let mut show_audits = false;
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
            TrackKind::Audit if cfg!(feature = "brick-audit") => show_audits = true,
            TrackKind::Audit => continue,
            TrackKind::Dandi | TrackKind::SubjectReview => show_reviews = true,
        }
        let entries = app.store.entries(track, false, None).await?;
        let entries = entries
            .into_iter()
            .filter(|entry| effective_state.is_empty() || entry_state(entry) == effective_state);
        if track.kind == TrackKind::Audit {
            audits.extend(
                entries
                    .filter(|entry| {
                        matches_search(
                            &term,
                            &[
                                &entry.id,
                                &entry.track_id,
                                entry_state(entry),
                                audit_label(entry),
                            ],
                        )
                    })
                    .map(TimedEntry::from),
            );
        } else {
            reviews.extend(
                entries
                    .filter(|entry| {
                        matches_search(
                            &term,
                            &[
                                &entry.id,
                                &entry.track_id,
                                entry.dandiset_id.as_deref().unwrap_or_default(),
                                entry_state(entry),
                            ],
                        ) || matches_search(&term, &[&ReviewSummary::label(entry)])
                    })
                    .map(TimedEntry::from),
            );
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
    // Both stores return canonical documents; sort across tracks without changing public lists.
    for entries in [&mut reviews, &mut audits] {
        entries.sort_unstable_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.entry.id.cmp(&b.entry.id))
                .then_with(|| a.entry.track_id.cmp(&b.entry.track_id))
        });
    }
    let reviews_pager = paginate(&mut reviews, pages[0], page_url(0));
    let audits_pager = paginate(&mut audits, pages[1], page_url(1));
    let mut principals = if browser.admin {
        app.store.list_principals().await?
    } else {
        vec![]
    };
    principals
        .retain(|p| matches_search(&term, &[&p.id, &p.subject, &p.issuer, principal_status(p)]));
    // Principals have no creation timestamp; use the ID on both stores.
    principals.sort_unstable_by(|a, b| a.id.cmp(&b.id));
    let principals_pager = paginate(&mut principals, pages[2], page_url(2));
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
    for TimedEntry { entry: review, .. } in &reviews {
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
        .into_iter()
        .map(|TimedEntry { entry, .. }| -> Result<_> {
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
        principals,
        principal_id: browser.principal.id,
        reviews,
        audits,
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
    state: &'static str,
    owner: String,
    subject: String,
    managed: bool,
}

fn timestamp(epoch: i64) -> String {
    chrono::DateTime::from_timestamp(epoch, 0)
        .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_else(|| epoch.to_string())
}
impl From<Token> for TokenRow {
    fn from(t: Token) -> Self {
        let managed = t.is_managed();
        let expires = t
            .expires_at
            .map(timestamp)
            .unwrap_or_else(|| "Never".to_owned());
        Self {
            id: t.id,
            name: t.managed_name,
            owner: t.principal_id,
            subject: String::new(),
            managed,
            scope: t.scopes.join(" "),
            allow: t
                .subject_allowlist
                .map_or_else(|| "All".into(), |v| v.join(", ")),
            tracks: t.track_scope.map_or_else(|| "All".into(), |v| v.join(", ")),
            expires,
            state: if t.revoked_at.is_some() {
                "Revoked"
            } else if t.expires_at.is_some_and(|epoch| epoch <= now()) {
                "Expired"
            } else {
                "Active"
            },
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
    let (list, principals) = if browser.admin {
        let principals: BTreeMap<_, _> = app
            .store
            .list_principals()
            .await?
            .into_iter()
            .map(|p| (p.id, p.subject))
            .collect();
        (app.store.all_tokens().await?, principals)
    } else {
        (
            app.store.tokens(&browser.principal.id).await?,
            BTreeMap::new(),
        )
    };
    let mut list: Vec<_> = list
        .into_iter()
        .filter_map(|token| {
            let mut row = TokenRow::from(token);
            let subject = principals.get(&row.owner).map_or("", String::as_str);
            let matches = matches_search(
                &term,
                &[
                    &row.id,
                    row.name.as_deref().unwrap_or_default(),
                    &row.tracks,
                    &row.allow,
                    &row.scope,
                    &row.expires,
                    row.state,
                    if row.managed {
                        "Managed"
                    } else {
                        "User-minted"
                    },
                    if browser.admin { &row.owner } else { "" },
                    subject,
                ],
            );
            if matches {
                row.subject = subject.to_owned();
                Some(row)
            } else {
                None
            }
        })
        .collect();
    list.sort_unstable_by(|a, b| a.id.cmp(&b.id));
    let page_url = |page| list_url(TOKENS, "", q, [("page", page)]);
    let Pagination { previous, next } = paginate(&mut list, query.page, page_url);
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
        tokens: list,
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
