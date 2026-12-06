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
    extract::{OriginalUri, Path, Query, Request, State},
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

pub async fn logout(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<Csrf>,
) -> Result<Response> {
    let browser = session(&app, &headers).await?;
    browser.csrf(&form.csrf)?;
    app.store.delete_session(&browser.session.id).await?;
    Ok((
        [(header::SET_COOKIE, app.auth()?.clear_session())],
        Redirect::to("/"),
    )
        .into_response())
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
    tracks: Vec<&'a TrackConfig>,
    selected: Option<&'a TrackConfig>,
    path: String,
    return_to: String,
    state: String,
    states: &'static [&'static str],
    show_reviews: bool,
    show_audits: bool,
    show_disclosure: bool,
    disclosure_tracks: Vec<&'a TrackConfig>,
    disclosure: Vec<Disclosure>,
    metadata: Vec<(String, String, String, String)>,
    principals: Vec<Principal>,
    live_tracks: Vec<&'a TrackConfig>,
    live_values: Vec<LiveValue>,
    developments: Vec<Development>,
    ship_states: Vec<ShipState>,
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

#[derive(Deserialize)]
pub(super) struct DashboardQuery {
    state: Option<String>,
}

fn admin_redirect(raw: Option<&str>) -> Redirect {
    let path = sanitize_return_to(raw);
    let under_admin = |p: &str| p == "/admin" || p.starts_with("/admin/");
    let raw_path = path.split(['?', '#']).next().unwrap_or_default();
    if under_admin(raw_path)
        && url::Url::parse(&format!("https://nexus.invalid{path}"))
            .is_ok_and(|url| under_admin(url.path()))
    {
        Redirect::to(&path)
    } else {
        Redirect::to("/admin")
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
    let state = query.state.unwrap_or_default();
    if !state.is_empty() && !STATES.contains(&state.as_str()) {
        return Err(Error::Bad("invalid moderation state"));
    }
    let path = selected.map_or_else(|| "/admin".into(), |track| format!("/admin/{}", track.id));
    let return_to = if state.is_empty() {
        path.clone()
    } else {
        format!("{path}?state={state}")
    };
    let mut reviews = Vec::new();
    let mut audits = Vec::new();
    let mut show_reviews = false;
    let mut show_audits = false;
    let mut disclosure_tracks = Vec::new();
    let mut live_tracks = Vec::new();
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
                live_tracks.push(track);
                continue;
            }
            TrackKind::Audit if cfg!(feature = "brick-audit") => show_audits = true,
            TrackKind::Audit => continue,
            TrackKind::Dandi | TrackKind::SubjectReview => show_reviews = true,
        }
        let entries = app.store.entries(track, false, None).await?;
        let entries = entries.into_iter().filter(|entry| {
            state.is_empty()
                || if entry.published_at.is_some() {
                    state == "published"
                } else {
                    entry.state == state
                }
        });
        if track.kind == TrackKind::Audit {
            audits.extend(entries);
        } else {
            reviews.extend(entries);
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
        entries.sort_by_cached_key(|entry| {
            let created_at = entry.document["created_at"]
                .as_str()
                .and_then(|at| chrono::DateTime::parse_from_rfc3339(at).ok());
            (std::cmp::Reverse(created_at), entry.id.clone())
        });
    }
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
    for review in &reviews {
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
        principals: if browser.admin {
            app.store.list_principals().await?
        } else {
            vec![]
        },
        principal_id: browser.principal.id,
        reviews,
        audits,
        tracks,
        selected,
        path,
        return_to,
        state,
        states: STATES,
        show_reviews,
        show_audits,
        show_disclosure: cfg!(feature = "brick-disclosure") && show_reviews,
        disclosure_tracks,
        disclosure,
        live_tracks,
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
    id: String,
    browser: Browser,
    form: Moderation,
    track: &TrackConfig,
) -> Result<Redirect> {
    browser.csrf(&form.csrf)?;
    if !valid_sha(&id) {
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
            &id,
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
    Ok(admin_redirect(form.return_to.as_deref()))
}

pub async fn review_state(
    State(app): State<App>,
    Path((slug, id)): Path<(String, String)>,
    headers: HeaderMap,
    Form(form): Form<Moderation>,
) -> Result<Redirect> {
    let browser = reviewer(&app, &headers).await?;
    moderate(&app, id, browser, form, app.review_track(&slug)?).await
}

pub async fn audit_state(
    State(app): State<App>,
    Path((slug, id)): Path<(String, String)>,
    headers: HeaderMap,
    Form(form): Form<Moderation>,
) -> Result<Redirect> {
    let browser = reviewer(&app, &headers).await?;
    moderate(
        &app,
        id,
        browser,
        form,
        app.kind_track(&slug, TrackKind::Audit)?,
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
pub async fn feedback(
    State(app): State<App>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(form): Form<FeedbackForm>,
) -> Result<Redirect> {
    let browser = reviewer(&app, &headers).await?;
    let track = app.disclosure_track(&slug)?;
    browser.csrf(&form.csrf)?;
    let doc = parse_json(form.record.as_bytes())?;
    if track.kind == TrackKind::Dandi && doc.get("dandiset_id").is_none() {
        return Err(Error::Bad("DANDI feedback requires dandiset_id"));
    }
    let (record, timers) = FeedbackRecord::validate(&doc, now())?;
    app.store
        .put_feedback(browser.credential(), track, record, timers, doc)
        .await?;
    app.project_live_track(track).await?;
    app.refresh_highlights_after_write().await;
    Ok(admin_redirect(form.return_to.as_deref()))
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
) -> Result<Redirect> {
    let browser = session(&app, &headers).await?;
    if !browser.admin {
        return Err(Error::Forbidden);
    }
    browser.csrf(&form.csrf)?;
    principal_id(&id)?;
    if browser.principal.id == id {
        return Err(Error::Bad("cannot disable your own principal"));
    }
    app.store.disable(browser.credential(), &id, now()).await?;
    Ok(admin_redirect(form.return_to.as_deref()))
}

pub async fn disable(
    State(app): State<App>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Form(form): Form<AdminForm>,
) -> Result<Redirect> {
    disable_principal(app, headers, id, form).await
}

pub async fn disable_form(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<DisableForm>,
) -> Result<Redirect> {
    disable_principal(app, headers, form.principal, form.action).await
}

pub async fn enable(
    State(app): State<App>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Form(form): Form<AdminForm>,
) -> Result<Redirect> {
    let browser = session(&app, &headers).await?;
    if !browser.admin {
        return Err(Error::Forbidden);
    }
    browser.csrf(&form.csrf)?;
    principal_id(&id)?;
    app.store
        .enable_principal(browser.credential(), &id)
        .await?;
    Ok(admin_redirect(form.return_to.as_deref()))
}

#[derive(Template)]
#[template(path = "tokens.html")]
struct Tokens<'a> {
    page: super::Page<'a>,
    csrf: String,
    tokens: Vec<TokenRow>,
    admin: bool,
}

struct TokenRow {
    id: String,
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

pub async fn tokens(State(app): State<App>, headers: HeaderMap) -> Result<Response> {
    let browser = reviewer(&app, &headers).await?;
    let list = if browser.admin {
        let principals: BTreeMap<_, _> = app
            .store
            .list_principals()
            .await?
            .into_iter()
            .map(|principal| (principal.id, principal.subject))
            .collect();
        app.store
            .all_tokens()
            .await?
            .into_iter()
            .map(|token| {
                let mut row = TokenRow::from(token);
                row.subject = principals.get(&row.owner).cloned().unwrap_or_default();
                row
            })
            .collect()
    } else {
        app.store
            .tokens(&browser.principal.id)
            .await?
            .into_iter()
            .map(Into::into)
            .collect()
    };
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
) -> Result<Html<String>> {
    let browser = reviewer(&app, &headers).await?;
    browser.csrf(&form.csrf)?;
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
            .with_session(Some(&browser))
            .private(true),
        token,
    })
}

pub async fn revoke(
    State(app): State<App>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Form(form): Form<Csrf>,
) -> Result<Redirect> {
    let browser = reviewer(&app, &headers).await?;
    browser.csrf(&form.csrf)?;
    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::NotFound);
    }
    app.store
        .revoke_token(browser.credential(), &id, now(), browser.admin)
        .await?;
    Ok(Redirect::to("/admin/tokens"))
}
