use super::{App, Error};
use crate::highlights::CachedHighlights;
use axum::{
    body::Bytes,
    extract::{
        Query, State, WebSocketUpgrade,
        ws::{Message, WebSocket, rejection::WebSocketUpgradeRejection},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use nexus_core::ALLOWED_HIGHLIGHTS_ORIGINS;
use serde::Deserialize;
use std::time::Duration;
use tokio::sync::watch;

#[derive(Clone, Copy)]
enum Format {
    Json,
    Bin,
}

fn origins(headers: &HeaderMap) -> impl Iterator<Item = &HeaderValue> {
    headers.get_all(header::ORIGIN).iter()
}

fn allowed_origin(origin: &HeaderValue) -> bool {
    ALLOWED_HIGHLIGHTS_ORIGINS
        .iter()
        .any(|allowed| origin == *allowed)
}

pub(super) fn cors(request: &HeaderMap, response: &mut Response, preflight: bool, post: bool) {
    let headers = response.headers_mut();
    headers.append(header::VARY, HeaderValue::from_static("Origin"));
    let mut origins = origins(request);
    if let Some(origin) = origins.next().filter(|origin| allowed_origin(origin))
        && origins.next().is_none()
    {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone());
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static(if post {
                "POST, OPTIONS"
            } else {
                "GET, OPTIONS"
            }),
        );
        if preflight {
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                HeaderValue::from_static(if post {
                    "Content-Type"
                } else {
                    "If-None-Match"
                }),
            );
            headers.insert(
                header::ACCESS_CONTROL_MAX_AGE,
                HeaderValue::from_static("600"),
            );
        } else {
            headers.insert(
                header::ACCESS_CONTROL_EXPOSE_HEADERS,
                HeaderValue::from_static("ETag"),
            );
        }
    }
}

pub(super) async fn options(headers: HeaderMap) -> Response {
    preflight(&headers, false)
}

pub(super) fn preflight(headers: &HeaderMap, post: bool) -> Response {
    let mut origins = origins(headers);
    let status = if origins.next().is_some_and(allowed_origin) && origins.next().is_none() {
        StatusCode::NO_CONTENT
    } else {
        StatusCode::FORBIDDEN
    };
    let mut response = status.into_response();
    cors(headers, &mut response, true, post);
    response
}

async fn cached(app: &App) -> super::Result<std::sync::Arc<CachedHighlights>> {
    app.highlights
        .get_or_init(app.highlights_owner, &app.store, &app.config)
        .await
        .map_err(|_| Error::Unavailable)
}

pub(super) async fn json(State(app): State<App>, headers: HeaderMap) -> Response {
    get(&app, headers, Format::Json).await
}

pub(super) async fn bin(State(app): State<App>, headers: HeaderMap) -> Response {
    get(&app, headers, Format::Bin).await
}

async fn get(app: &App, headers: HeaderMap, format: Format) -> Response {
    let mut response = match cached(app).await {
        Ok(current) => {
            let (body, etag, content_type) = match format {
                Format::Json => (&current.json, &current.etag_json, "application/json"),
                Format::Bin => (&current.bin, &current.etag_bin, "application/octet-stream"),
            };
            let mut response = if none_match(&headers, etag) {
                StatusCode::NOT_MODIFIED.into_response()
            } else {
                ([(header::CONTENT_TYPE, content_type)], body.clone()).into_response()
            };
            response.headers_mut().insert(header::ETAG, etag.clone());
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
            response
        }
        Err(error) => error.into_response(),
    };
    cors(&headers, &mut response, false, false);
    response
}

pub(super) fn none_match(headers: &HeaderMap, etag: &HeaderValue) -> bool {
    headers.get_all(header::IF_NONE_MATCH).iter().any(|value| {
        let mut quoted = false;
        value
            .as_bytes()
            .split(|&byte| {
                if byte == b'"' {
                    quoted = !quoted;
                }
                byte == b',' && !quoted
            })
            .any(|tag| {
                let tag = tag.trim_ascii();
                tag == b"*" || tag.strip_prefix(b"W/").unwrap_or(tag) == etag.as_bytes()
            })
    })
}

#[derive(Deserialize)]
pub(super) struct WsQuery {
    format: Option<String>,
}

pub(super) async fn ws(
    State(app): State<App>,
    headers: HeaderMap,
    Query(query): Query<WsQuery>,
    upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    let mut values = origins(&headers);
    if let Some(origin) = values.next()
        && (values.next().is_some() || !allowed_origin(origin))
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let format = match query.format.as_deref() {
        None | Some("json") => Format::Json,
        Some("bin") => Format::Bin,
        _ => return StatusCode::BAD_REQUEST.into_response(),
    };
    let upgrade = match upgrade {
        Ok(value) => value,
        Err(rejection) => return rejection.into_response(),
    };
    let Ok(permit) = app.highlights_ws.clone().try_acquire_owned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if let Err(error) = cached(&app).await {
        return error.into_response();
    }
    upgrade
        .max_message_size(4096)
        .max_frame_size(4096)
        .on_upgrade(move |socket| async move {
            let _permit = permit;
            push(app, socket, format).await;
        })
}

async fn push(app: App, mut socket: WebSocket, format: Format) {
    let Some((mut updates, mut epoch)) = app.highlights.subscribe(app.highlights_owner) else {
        return;
    };
    let mut keepalive = tokio::time::interval(Duration::from_secs(30));
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    keepalive.tick().await;
    let mut awaiting_pong = false;
    loop {
        let (current, snapshot_epoch) = updates.borrow_and_update().clone();
        let frame = match format {
            Format::Json => Message::Text(current.json.clone().try_into().expect("JSON is UTF-8")),
            Format::Bin => Message::Binary(Bytes::clone(&current.bin)),
        };
        if !send_snapshot(
            &mut epoch,
            snapshot_epoch,
            || app.highlights.is_owner(app.highlights_owner),
            async {
                matches!(
                    tokio::time::timeout(Duration::from_secs(5), socket.send(frame)).await,
                    Ok(Ok(()))
                )
            },
        )
        .await
        {
            return;
        }
        loop {
            tokio::select! {
                biased;
                () = async {
                    let _ = epoch.wait_for(|_| !app.highlights.is_owner(app.highlights_owner)).await;
                } => return,
                message = socket.recv() => match message {
                    None | Some(Ok(Message::Close(_)) | Err(_)) => return,
                    Some(Ok(Message::Pong(payload))) if payload.is_empty() => awaiting_pong = false,
                    Some(Ok(_)) => {},
                },
                _ = keepalive.tick() => {
                    if awaiting_pong || !matches!(
                        tokio::time::timeout(Duration::from_secs(5), socket.send(Message::Ping(Bytes::new()))).await,
                        Ok(Ok(()))
                    ) {
                        return;
                    }
                    awaiting_pong = true;
                }
                next = updates.changed() => {
                    if next.is_err() {
                        return;
                    }
                    break;
                }
            }
        }
    }
}

async fn send_snapshot(
    epoch: &mut watch::Receiver<u64>,
    snapshot_epoch: u64,
    is_owner: impl Fn() -> bool,
    send: impl std::future::Future<Output = bool>,
) -> bool {
    tokio::select! {
        biased;
        _ = epoch.wait_for(|&current| current != snapshot_epoch || !is_owner()) => false,
        sent = send => sent,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn blocked_snapshot_is_cancelled_and_updates_are_latest_only() {
        let (updates, mut receiver) = watch::channel("initial");
        let (epochs, mut epoch) = watch::channel(0);
        let (started, ready) = tokio::sync::oneshot::channel();
        let (release, blocked) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            send_snapshot(&mut epoch, 0, || true, async {
                let _ = started.send(());
                let _ = blocked.await;
                true
            })
            .await
        });
        ready.await.unwrap();
        updates.send_replace("withdrawn snapshot");
        updates.send_replace("empty");
        epochs.send_replace(1);
        assert!(!task.await.unwrap());
        assert!(release.send(()).is_err());
        receiver.changed().await.unwrap();
        assert_eq!(*receiver.borrow_and_update(), "empty");
        assert!(!receiver.has_changed().unwrap());

        let mut epoch = epochs.subscribe();
        assert!(send_snapshot(&mut epoch, 1, || true, async { true }).await);
        assert!(
            !send_snapshot(&mut epoch, 1, || false, async {
                panic!("old owner sent a frame")
            })
            .await
        );
    }
}
