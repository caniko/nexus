use super::{App, Error, Result, highlights};
use crate::{
    auth::Actor,
    live::{
        BATCH_LIMIT, Development, DevelopmentInput, Ingest, IngestReceipt, LiveEvent, LiveValue,
        ValueInput, ValueKey, origin, safe_json, valid_development, valid_value,
    },
};
use axum::{
    Json,
    body::Bytes,
    extract::{MatchedPath, Path, Query, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{
        IntoResponse, Response, Sse,
        sse::{Event, KeepAlive},
    },
};
use chrono::{Datelike, Utc};
use nexus_core::{TrackKind, config::valid_key, sha256};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{collections::HashSet, sync::Arc, time::Duration};
use tokio::sync::{OwnedSemaphorePermit, broadcast, watch};

pub(super) const VALUES_PAGE_SIZE: u16 = 3;

fn local_origin(app: &App) -> String {
    origin(&app.config().site.public_origin).expect("validated origin")
}

fn enabled_tracks(app: &App) -> Vec<String> {
    app.config()
        .tracks
        .iter()
        .filter(|t| t.enabled)
        .map(|t| t.id.clone())
        .collect()
}

fn select_tracks(app: &App, track: Option<String>) -> Result<Vec<String>> {
    match track {
        Some(track) => {
            app.track(&track)?;
            Ok(vec![track])
        }
        None => Ok(enabled_tracks(app)),
    }
}

pub(super) async fn cors(request: Request, next: Next) -> Response {
    let post = request.method() == Method::POST;
    if request.method() == Method::OPTIONS {
        return next.run(request).await;
    }
    let headers = request.headers().clone();
    let mut response = next.run(request).await;
    highlights::cors(&headers, &mut response, false, post);
    response
}

pub(super) async fn cors_errors(request: Request, next: Next) -> Response {
    let path = request
        .extensions()
        .get::<MatchedPath>()
        .map(MatchedPath::as_str);
    if !matches!(
        path,
        Some(
            "/api/public/v1/values"
                | "/api/public/v1/values/{track}/{key}"
                | "/api/public/v1/values/batch"
                | "/api/public/v1/developments"
                | "/api/public/v1/stream"
        )
    ) {
        return next.run(request).await;
    }
    let post = path == Some("/api/public/v1/values/batch");
    let headers = request.headers().clone();
    let mut response = next.run(request).await;
    if matches!(
        response.status(),
        StatusCode::TOO_MANY_REQUESTS | StatusCode::REQUEST_TIMEOUT
    ) && !response
        .headers()
        .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
    {
        highlights::cors(&headers, &mut response, false, post);
    }
    response
}

pub(super) async fn batch_options(headers: HeaderMap) -> Response {
    highlights::preflight(&headers, true)
}

pub(super) async fn stream_options(headers: HeaderMap) -> Response {
    let mut response = highlights::preflight(&headers, false);
    if let Some(allowed) = response
        .headers_mut()
        .get_mut(header::ACCESS_CONTROL_ALLOW_HEADERS)
    {
        *allowed = HeaderValue::from_static("If-None-Match, Last-Event-ID");
    }
    response
}

#[derive(Deserialize)]
pub(super) struct ValuesQuery {
    track: Option<String>,
    prefix: Option<String>,
    after_track: Option<String>,
    after_key: Option<String>,
    limit: Option<u16>,
}

pub(super) async fn values(
    State(app): State<App>,
    Query(query): Query<ValuesQuery>,
) -> Result<Json<Value>> {
    let tracks = select_tracks(&app, query.track)?;
    if query
        .prefix
        .as_deref()
        .is_some_and(|p| !p.is_empty() && !valid_key(p))
    {
        return Err(Error::Bad("invalid key prefix"));
    }
    let after = match (query.after_track, query.after_key) {
        (None, None) => None,
        (Some(track), Some(key)) if valid_key(&track) && valid_key(&key) => {
            Some(ValueKey { track, key })
        }
        _ => return Err(Error::Bad("invalid values cursor")),
    };
    let limit = query
        .limit
        .unwrap_or(VALUES_PAGE_SIZE)
        .clamp(1, VALUES_PAGE_SIZE);
    let mut values = app
        .live()?
        .values_page(&tracks, query.prefix.as_deref(), after.as_ref(), limit + 1)
        .await?;
    let next = if values.len() > usize::from(limit) {
        values.pop();
        values
            .last()
            .map(|value| json!({"after_track": value.track, "after_key": value.data.key}))
    } else {
        None
    };
    let now = Utc::now();
    Ok(Json(json!({
        "schema_version": 1, "origin": local_origin(&app), "generated_at": now,
        "values": values.iter().map(|v| v.dto(now)).collect::<Vec<_>>(),
        "next": next,
    })))
}

#[derive(Deserialize)]
pub(super) struct HistoryQuery {
    history: Option<u16>,
}

pub(super) async fn value(
    State(app): State<App>,
    Path((track, key)): Path<(String, String)>,
    Query(query): Query<HistoryQuery>,
) -> Result<Json<Value>> {
    app.track(&track)?;
    if !valid_key(&key) {
        return Err(Error::Bad("invalid key"));
    }
    let store = app.live()?;
    let pair = ValueKey {
        track: track.clone(),
        key,
    };
    let value = store
        .values(&[track], Some(std::slice::from_ref(&pair)), None)
        .await?
        .pop()
        .ok_or(Error::NotFound)?;
    let mut dto = value.dto(Utc::now());
    if let Some(limit) = query.history {
        dto["history"] = json!(
            store
                .history(&pair, i64::from(limit.min(VALUES_PAGE_SIZE)))
                .await?
        );
    }
    Ok(Json(dto))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Batch {
    keys: Vec<ValueKey>,
}

pub(super) async fn batch(State(app): State<App>, Json(batch): Json<Batch>) -> Result<Json<Value>> {
    let mut keys = HashSet::new();
    if batch.keys.len() > usize::from(VALUES_PAGE_SIZE)
        || batch
            .keys
            .iter()
            .any(|k| !valid_key(&k.track) || !valid_key(&k.key) || !keys.insert((&k.track, &k.key)))
    {
        return Err(Error::Bad("expected at most three distinct valid keys"));
    }
    for pair in &batch.keys {
        app.track(&pair.track)?;
    }
    let values = app
        .live()?
        .values(&enabled_tracks(&app), Some(&batch.keys), None)
        .await?;
    let found: HashSet<_> = values.iter().map(|v| (&v.track, &v.data.key)).collect();
    let missing: Vec<_> = batch
        .keys
        .iter()
        .filter(|k| !found.contains(&(&k.track, &k.key)))
        .collect();
    let now = Utc::now();
    Ok(Json(json!({
        "schema_version": 1, "origin": local_origin(&app),
        "values": values.iter().map(|v| v.dto(now)).collect::<Vec<_>>(), "missing": missing,
    })))
}

#[derive(Deserialize)]
pub(super) struct DevelopmentsQuery {
    track: Option<String>,
    #[serde(default)]
    since_seq: i64,
    limit: Option<u16>,
}

pub(super) async fn developments(
    State(app): State<App>,
    Query(query): Query<DevelopmentsQuery>,
    headers: HeaderMap,
) -> Result<Response> {
    let tracks = select_tracks(&app, query.track)?;
    if query.since_seq < 0 || query.limit == Some(0) {
        return Err(Error::Bad("invalid sequence or limit"));
    }
    let developments = app
        .live()?
        .developments(
            &tracks,
            Some(query.since_seq),
            i64::from(
                query
                    .limit
                    .unwrap_or(VALUES_PAGE_SIZE)
                    .min(VALUES_PAGE_SIZE),
            ),
        )
        .await?;
    let body = serde_json::to_vec(&json!({
        "schema_version": 1, "origin": local_origin(&app),
        "next_seq": developments.last().map_or(query.since_seq, |d| d.seq),
        "developments": developments.iter().map(Development::dto).collect::<Vec<_>>(),
    }))
    .map_err(Error::internal)?;
    let tag = HeaderValue::from_str(&format!("\"{}\"", sha256(&body))).map_err(Error::internal)?;
    let mut response = if super::highlights::none_match(&headers, &tag) {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        ([(header::CONTENT_TYPE, "application/json")], body).into_response()
    };
    response.headers_mut().insert(header::ETAG, tag);
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, no-cache"),
    );
    Ok(response)
}

#[derive(Deserialize)]
pub(super) struct StreamQuery {
    tracks: Option<String>,
    keys: Option<String>,
}

struct Subscription {
    app: App,
    tracks: Vec<String>,
    keys: Option<HashSet<String>>,
    cursor: i64,
    events: broadcast::Receiver<LiveEvent>,
    shutdown: watch::Receiver<bool>,
    replay: bool,
    checkpoint: bool,
    _permit: OwnedSemaphorePermit,
}

impl Subscription {
    async fn next(mut self) -> Result<Option<(Event, Self)>> {
        loop {
            if *self.shutdown.borrow() || self.events.len() > crate::live::LIVE_EVENT_CAPACITY {
                return Ok(None);
            }
            if std::mem::take(&mut self.checkpoint) {
                let event = Event::default()
                    .event("checkpoint")
                    .id(self.cursor.to_string())
                    .data("{}");
                return Ok(Some((event, self)));
            }
            if self.replay {
                // Buffer at most one record: each accepted payload can approach the body limit.
                if let Some(development) = self
                    .app
                    .live()?
                    .developments(&self.tracks, Some(self.cursor), 1)
                    .await?
                    .pop()
                {
                    self.cursor = development.seq;
                    let event = Event::default()
                        .event("development")
                        .id(self.cursor.to_string())
                        .json_data(development.dto())
                        .map_err(Error::internal)?;
                    return Ok(Some((event, self)));
                }
                self.replay = false;
            }
            let signal = tokio::select! {
                _ = self.shutdown.changed() => return Ok(None),
                signal = self.events.recv() => signal,
            };
            match signal {
                Ok(LiveEvent::Development) => self.replay = true,
                // There is no value replay. Reconnecting clients refresh their snapshot.
                Ok(LiveEvent::Reset) | Err(_) => return Ok(None),
                Ok(LiveEvent::Value { track, key }) => {
                    if !self.tracks.contains(&track)
                        || !self.keys.as_ref().is_none_or(|keys| keys.contains(&key))
                    {
                        continue;
                    }
                    let pair = ValueKey { track, key };
                    let Some(value) = self
                        .app
                        .live()?
                        .values(&self.tracks, Some(&[pair]), None)
                        .await?
                        .pop()
                    else {
                        // Withdrawn or made private: reconnect reloads the current values.
                        return Ok(None);
                    };
                    let event = Event::default()
                        .event("value_updated")
                        .json_data(value.dto(Utc::now()))
                        .map_err(Error::internal)?;
                    return Ok(Some((event, self)));
                }
            }
        }
    }
}

pub(super) async fn stream(
    State(app): State<App>,
    Query(query): Query<StreamQuery>,
    headers: HeaderMap,
) -> Result<Response> {
    let permit = Arc::clone(&app.live_streams)
        .try_acquire_owned()
        .map_err(|_| Error::Unavailable)?;
    let tracks = match query.tracks.filter(|tracks| !tracks.is_empty()) {
        Some(tracks) => {
            let tracks: Vec<_> = tracks.split(',').map(str::to_owned).collect();
            if tracks.len() > BATCH_LIMIT {
                return Err(Error::Bad("too many stream tracks"));
            }
            for track in &tracks {
                app.track(track)?;
            }
            tracks
        }
        None => enabled_tracks(&app),
    };
    let keys = query
        .keys
        .map(|keys| -> Result<_> {
            let keys: HashSet<_> = keys.split(',').map(str::to_owned).collect();
            if keys.len() > BATCH_LIMIT || keys.iter().any(|k| !valid_key(k)) {
                return Err(Error::Bad("invalid stream keys"));
            }
            Ok(keys)
        })
        .transpose()?;
    let after = headers
        .get("last-event-id")
        .map(|v| {
            v.to_str()
                .ok()
                .and_then(|v| v.parse::<i64>().ok())
                .filter(|v| *v >= 0)
                .ok_or(Error::Bad("invalid Last-Event-ID"))
        })
        .transpose()?;
    let events = app.live()?.subscribe().await?;
    let cursor = match after {
        Some(seq) => seq,
        None => app
            .live()?
            .developments(&tracks, None, 1)
            .await?
            .first()
            .map_or(0, |d| d.seq),
    };
    let subscription = Subscription {
        shutdown: app.stop_live_streams.subscribe(),
        app,
        tracks,
        keys,
        cursor,
        events,
        replay: after.is_some(),
        checkpoint: after.is_none(),
        _permit: permit,
    };
    let response = Sse::new(futures_util::stream::try_unfold(
        subscription,
        |sub| async move {
            sub.next()
                .await
                .map_err(|_| std::io::Error::other("live stream failed"))
        },
    ))
    .keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(30))
            .text("keepalive"),
    )
    .into_response();
    Ok(([("x-accel-buffering", "no")], response).into_response())
}

async fn scoped_actor(app: &App, track: &str, headers: &HeaderMap) -> Result<Actor> {
    let actor = app.auth()?.actor(headers).await?;
    if !actor.permits_track(track) || !actor.permits_subject(None) {
        return Err(Error::Forbidden);
    }
    app.track(track)?;
    Ok(actor)
}

async fn local_writer(app: &App, track: &str, headers: &HeaderMap) -> Result<Actor> {
    let actor = scoped_actor(app, track, headers).await?;
    if app.track(track)?.kind != TrackKind::LiveFeed {
        return Err(Error::Forbidden);
    }
    if actor.auth_kind == "workload" && !app.config().accepted_peers.is_empty() {
        let principal = app
            .store
            .principal(&actor.principal_id)
            .await?
            .ok_or(Error::Forbidden)?;
        if principal.issuer == crate::db::WORKLOAD_PRINCIPAL_ISSUER
            && let Some(id) = principal.subject.strip_prefix("workload:")
            && app.config().accepted_peers.iter().any(|peer| peer.id == id)
        {
            return Err(Error::Forbidden);
        }
    }
    Ok(actor)
}

fn json_input<T: DeserializeOwned>(headers: &HeaderMap, bytes: &[u8]) -> Result<T> {
    serde_json::from_value(parsed_input(headers, bytes)?)
        .map_err(|_| Error::Bad("malformed JSON or invalid field type"))
}

fn parsed_input(headers: &HeaderMap, bytes: &[u8]) -> Result<Value> {
    let json_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"));
    if !json_type {
        return Err(Error::Bad("expected application/json"));
    }
    let value = nexus_core::parse_json(bytes)?;
    if !safe_json(&value) {
        return Err(Error::Bad(
            "unsupported JSON or normalized JSON exceeds 2 MiB",
        ));
    }
    Ok(value)
}

fn check_values<'a>(kind: TrackKind, values: impl Iterator<Item = &'a ValueInput>) -> Result<()> {
    let mut seen = HashSet::new();
    for data in values {
        if !valid_value(data)
            || !seen.insert(data.key.as_str())
            || (kind == TrackKind::Audit && data.key.starts_with("audit."))
            || (matches!(kind, TrackKind::Dandi | TrackKind::SubjectReview)
                && data.key.starts_with("impact."))
        {
            return Err(Error::Bad(
                "invalid, duplicate or reserved live value key or field",
            ));
        }
    }
    Ok(())
}

fn check_development(data: &DevelopmentInput) -> Result<()> {
    if !valid_development(data)
        || data.kind == "publication_projection"
        || data.id.starts_with("projection:")
    {
        return Err(Error::Bad("invalid or reserved development fields"));
    }
    Ok(())
}

fn local_development(track: &str, source: String, data: DevelopmentInput) -> Development {
    Development {
        seq: 0,
        track: track.into(),
        source_origin: source,
        hop_count: 0,
        data,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PutValues {
    values: Vec<ValueInput>,
    #[serde(default)]
    emit_development: bool,
    development_title: Option<String>,
    development_summary: Option<String>,
}

pub(super) async fn put_values(
    State(app): State<App>,
    Path(track): Path<String>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<Json<Value>> {
    let actor = local_writer(&app, &track, &headers).await?;
    let body: PutValues = json_input(&headers, &bytes)?;
    let kind = TrackKind::LiveFeed;
    if body.values.is_empty() || body.values.len() > BATCH_LIMIT {
        return Err(Error::Bad("expected 1–256 values"));
    }
    check_values(kind, body.values.iter())?;
    let source_origin = local_origin(&app);
    let now = Utc::now();
    let development = if body.emit_development {
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(Error::internal)?;
        let data = DevelopmentInput {
            id: format!("values:{}", hex::encode(id)),
            kind: "values_updated".into(),
            title: body
                .development_title
                .unwrap_or_else(|| "Live values updated".into()),
            summary: body.development_summary.unwrap_or_default(),
            canonical_url: format!("{source_origin}/{track}"),
            occurred_at: now,
            tags: vec![],
            payload: json!({}),
            is_public: body.values.iter().all(|v| v.is_public),
        };
        check_development(&data)?;
        vec![local_development(&track, source_origin.clone(), data)]
    } else {
        vec![]
    };
    let count = body.values.len();
    let values = body
        .values
        .into_iter()
        .map(|data| LiveValue {
            track: track.clone(),
            source_origin: source_origin.clone(),
            observed_at: now,
            hop_count: 0,
            data,
        })
        .collect();
    let receipt = app
        .live()?
        .write(&track, actor.credential(), values, development, true)
        .await?;
    Ok(Json(json!({
        "upserted": receipt.upserted, "unchanged": count - receipt.upserted,
        "development_seq": receipt.developments.first().map(|(seq, _)| seq),
    })))
}

pub(super) async fn post_development(
    State(app): State<App>,
    Path(track): Path<String>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<Json<Value>> {
    let actor = local_writer(&app, &track, &headers).await?;
    let data: DevelopmentInput = json_input(&headers, &bytes)?;
    check_development(&data)?;
    let dev = local_development(&track, local_origin(&app), data);
    let result = app
        .live()?
        .write(&track, actor.credential(), vec![], vec![dev], false)
        .await?;
    let (seq, created) = result.developments[0];
    Ok(Json(json!({"seq": seq, "created": created})))
}

pub(super) async fn ingest(
    State(app): State<App>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<Json<IngestReceipt>> {
    let actor = app.auth()?.actor(&headers).await?;
    if actor.auth_kind != "workload" || actor.track_scope.is_none() || !actor.permits_subject(None)
    {
        return Err(Error::Forbidden);
    }
    let principal = app
        .store
        .principal(&actor.principal_id)
        .await?
        .ok_or(Error::Forbidden)?;
    if principal.issuer != crate::db::WORKLOAD_PRINCIPAL_ISSUER {
        return Err(Error::Forbidden);
    }
    let id = principal
        .subject
        .strip_prefix("workload:")
        .ok_or(Error::Forbidden)?;
    let peer = app
        .config()
        .accepted_peers
        .iter()
        .find(|peer| peer.id == id)
        .ok_or(Error::Forbidden)?;
    let value = parsed_input(&headers, &bytes)?;
    for collection in ["values", "developments"] {
        if value[collection].as_array().is_some_and(|records| {
            records
                .iter()
                .any(|record| !record["is_public"].is_boolean())
        }) {
            return Err(Error::Bad("federation records require explicit visibility"));
        }
    }
    let mut body: Ingest = serde_json::from_value(value)
        .map_err(|_| Error::Bad("malformed JSON or invalid field type"))?;
    let track = &body.target_track;
    let sender = origin(&body.source_origin).ok_or(Error::Forbidden)?;
    if !actor.permits_track(track)
        || !peer.allowed_tracks.contains(track)
        || origin(&peer.origin).as_ref() != Some(&sender)
    {
        return Err(Error::Forbidden);
    }
    app.track(track)?;
    if body.values.len() > BATCH_LIMIT || body.developments.len() > BATCH_LIMIT {
        return Err(Error::Bad("federation batch exceeds 256 records per type"));
    }
    let own = local_origin(&app);
    let check_source = |source: &mut String, hops: i32, public: bool| -> Result<()> {
        let canonical = origin(source).ok_or(Error::Bad("invalid record source origin"))?;
        if hops <= 0
            || hops as u32 > peer.max_hops
            || canonical == own
            || (hops == 1 && canonical != sender)
            || (!public && !peer.allow_private)
        {
            return Err(Error::Forbidden);
        }
        *source = canonical;
        Ok(())
    };
    check_values(app.track(track)?.kind, body.values.iter().map(|v| &v.data))?;
    for v in &mut body.values {
        if v.track != *track || v.observed_at.year() < 1 {
            return Err(Error::Bad("invalid value track or observed_at"));
        }
        check_source(&mut v.source_origin, v.hop_count, v.data.is_public)?;
    }
    let mut highest_remote_seq = 0;
    for d in &mut body.developments {
        if d.track != *track || d.seq <= 0 || !valid_development(&d.data) {
            return Err(Error::Bad("invalid development track, sequence or fields"));
        }
        check_source(&mut d.source_origin, d.hop_count, d.data.is_public)?;
        highest_remote_seq = highest_remote_seq.max(d.seq);
    }
    let (values, developments) = (body.values.len(), body.developments.len());
    let result = app
        .live()?
        .write(
            track,
            actor.credential(),
            body.values,
            body.developments,
            false,
        )
        .await?;
    let accepted_developments = result
        .developments
        .iter()
        .filter(|(_, created)| *created)
        .count();
    Ok(Json(IngestReceipt {
        accepted_values: result.upserted,
        unchanged_values: values - result.upserted,
        accepted_developments,
        duplicate_developments: developments - accepted_developments,
        highest_remote_seq,
    }))
}
