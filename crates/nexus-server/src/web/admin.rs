use super::{
    App, Error, Result,
    public::{ReviewSummary, subject_label},
    render,
};
use crate::{
    auth::Browser,
    db::{Action, Entry, PublicationApproval, Token},
};
use askama::Template;
use axum::{
    Form,
    extract::{Path, Query, State},
    http::{HeaderMap, header},
    response::{Html, IntoResponse, Redirect, Response},
};
use nexus_core::{TrackConfig, TrackKind, bundle::valid_sha, canonical_json_bytes, now, sha256};
#[cfg(feature = "brick-disclosure")]
use nexus_core::{feedback::FeedbackRecord, parse_json};
use serde::Deserialize;
use std::collections::BTreeMap;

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
    code: String,
    state: String,
}

pub async fn login(State(app): State<App>) -> Result<Response> {
    let (url, binding) = app.auth()?.begin().await?;
    Ok(([(header::SET_COOKIE, binding)], Redirect::to(url.as_str())).into_response())
}

pub async fn callback(
    State(app): State<App>,
    headers: HeaderMap,
    Query(q): Query<Callback>,
) -> Result<Response> {
    let session_cookie = app.auth()?.callback(&headers, &q.code, &q.state).await?;
    let mut response = Redirect::to("/").into_response();
    response
        .headers_mut()
        .append(header::SET_COOKIE, session_cookie);
    response
        .headers_mut()
        .append(header::SET_COOKIE, app.auth()?.clear_binding());
    Ok(response)
}

#[derive(Deserialize)]
pub(super) struct Csrf {
    #[serde(default)]
    csrf: String,
}

#[derive(Template)]
#[template(path = "logout.html")]
struct Logout<'a> {
    page: super::Page<'a>,
    csrf: String,
}

pub async fn logout_page(State(app): State<App>, headers: HeaderMap) -> Result<Html<String>> {
    let browser = session(&app, &headers).await?;
    render(Logout {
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
    })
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
    disclosure_track: Option<&'a TrackConfig>,
    disclosure: Vec<Disclosure>,
    metadata: Vec<(String, String, String, String)>,
}

struct ReviewRow {
    entry: Entry,
    summary: ReviewSummary,
    label: &'static str,
    metadata_sha: String,
    disclosure: bool,
}

struct Disclosure {
    id: String,
    status: String,
    bucket: &'static str,
    reminder_due: String,
    eligible: String,
}

pub async fn index(State(app): State<App>, headers: HeaderMap) -> Result<Html<String>> {
    dashboard(&app, &headers, None).await
}

pub async fn track_index(
    State(app): State<App>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    dashboard(&app, &headers, Some(app.track(&slug)?)).await
}

async fn dashboard(
    app: &App,
    headers: &HeaderMap,
    selected: Option<&TrackConfig>,
) -> Result<Html<String>> {
    let browser = reviewer(app, headers).await?;
    let tracks: Vec<_> = app.config().tracks.iter().filter(|t| t.enabled).collect();
    let mut reviews = Vec::new();
    let mut audits = Vec::new();
    #[cfg(feature = "brick-disclosure")]
    let mut feedback = Vec::new();
    let disclosure_track = selected.filter(|t| t.disclosure).or_else(|| {
        if selected.is_none() {
            tracks.iter().copied().find(|t| t.disclosure)
        } else {
            None
        }
    });
    for track in tracks
        .iter()
        .copied()
        .filter(|t| selected.is_none_or(|s| s.id == t.id))
    {
        let entries = app.store.entries(track, false, None).await?;
        if track.kind == TrackKind::Audit {
            audits.extend(entries);
        } else {
            reviews.extend(entries);
            #[cfg(feature = "brick-disclosure")]
            feedback.extend(
                app.store
                    .feedback(track, None, false)
                    .await?
                    .into_iter()
                    .map(|doc| (&track.id, doc)),
            );
        }
    }
    #[cfg(not(feature = "brick-disclosure"))]
    let disclosure = vec![];
    #[cfg(feature = "brick-disclosure")]
    let disclosure = feedback
        .iter()
        .map(|(track_id, f)| -> Result<Disclosure> {
            let now = now();
            let (record, timers) = FeedbackRecord::validate(f, now)?;
            Ok(Disclosure {
                id: format!("{track_id}/{}", record.feedback_id),
                status: f["status"].as_str().unwrap_or("").to_owned(),
                bucket: record.bucket(timers, now),
                reminder_due: timers.due.map(timestamp).unwrap_or_else(|| "N/A".into()),
                eligible: timers
                    .eligible
                    .map(timestamp)
                    .unwrap_or_else(|| "N/A".into()),
            })
        })
        .collect::<Result<_>>()?;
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
            Ok(ReviewRow {
                summary: ReviewSummary::new(track, &entry),
                label: subject_label(track),
                entry,
                metadata_sha,
                disclosure: track.disclosure,
            })
        })
        .collect::<Result<_>>()?;
    render(Dashboard {
        page: app
            .page(
                "admin",
                &selected.map_or_else(|| "/admin".into(), |track| format!("/admin/{}", track.id)),
                "Reviewer console",
                "Review queued records and manage publication.",
            )
            .with_session(Some(&browser))
            .private(true),
        csrf: browser.session.csrf,
        admin: browser.admin,
        principal_id: browser.principal.id,
        reviews,
        audits,
        tracks,
        disclosure_track,
        disclosure,
        metadata: metadata
            .into_iter()
            .filter_map(|((track, id), revision)| revision.map(|(sha, doc)| (track, id, sha, doc)))
            .collect(),
    })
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
}

async fn moderate(
    app: &App,
    id: String,
    headers: HeaderMap,
    form: Moderation,
    track: &TrackConfig,
) -> Result<Redirect> {
    let browser = reviewer(app, &headers).await?;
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
    Ok(Redirect::to("/admin"))
}

pub async fn review_state(
    State(app): State<App>,
    Path((slug, id)): Path<(String, String)>,
    headers: HeaderMap,
    Form(form): Form<Moderation>,
) -> Result<Redirect> {
    moderate(&app, id, headers, form, app.review_track(&slug)?).await
}

pub async fn audit_state(
    State(app): State<App>,
    Path((slug, id)): Path<(String, String)>,
    headers: HeaderMap,
    Form(form): Form<Moderation>,
) -> Result<Redirect> {
    moderate(
        &app,
        id,
        headers,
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
    Ok(Redirect::to("/admin"))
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
    #[serde(default)]
    csrf: String,
    principal: String,
}

async fn disable_principal(
    app: App,
    headers: HeaderMap,
    id: String,
    csrf: String,
) -> Result<Redirect> {
    let browser = session(&app, &headers).await?;
    if !browser.admin {
        return Err(Error::Forbidden);
    }
    browser.csrf(&csrf)?;
    principal_id(&id)?;
    app.store.disable(browser.credential(), &id, now()).await?;
    Ok(Redirect::to("/admin"))
}

pub async fn disable(
    State(app): State<App>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Form(form): Form<Csrf>,
) -> Result<Redirect> {
    disable_principal(app, headers, id, form.csrf).await
}

pub async fn disable_form(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<DisableForm>,
) -> Result<Redirect> {
    disable_principal(app, headers, form.principal, form.csrf).await
}

#[derive(Template)]
#[template(path = "tokens.html")]
struct Tokens<'a> {
    page: super::Page<'a>,
    csrf: String,
    tokens: Vec<TokenRow>,
}

struct TokenRow {
    id: String,
    scope: String,
    allow: String,
    tracks: String,
    expires: String,
    state: &'static str,
}

fn timestamp(epoch: i64) -> String {
    chrono::DateTime::from_timestamp(epoch, 0)
        .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_else(|| epoch.to_string())
}
impl From<Token> for TokenRow {
    fn from(t: Token) -> Self {
        let expires = t
            .expires_at
            .map(timestamp)
            .unwrap_or_else(|| "Never".to_owned());
        Self {
            id: t.id,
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

pub async fn tokens(State(app): State<App>, headers: HeaderMap) -> Result<Html<String>> {
    let browser = reviewer(&app, &headers).await?;
    let list = app.store.tokens(&browser.principal.id).await?;
    render(Tokens {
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
        tokens: list.into_iter().map(Into::into).collect(),
    })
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
    app.store.revoke(browser.credential(), &id, now()).await?;
    Ok(Redirect::to("/admin/tokens"))
}
