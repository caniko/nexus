use super::{App, Result};
use crate::auth::Actor;
use axum::{Json, extract::State, http::HeaderMap};

pub async fn whoami(State(app): State<App>, headers: HeaderMap) -> Result<Json<Actor>> {
    Ok(Json(app.auth()?.actor(&headers).await?))
}

#[cfg(any(
    feature = "brick-subject-review",
    feature = "brick-audit",
    feature = "brick-disclosure"
))]
pub(super) use track_routes::*;

#[cfg(any(
    feature = "brick-subject-review",
    feature = "brick-audit",
    feature = "brick-disclosure"
))]
mod track_routes {
    use super::super::Error;
    use super::*;
    #[cfg(any(feature = "brick-subject-review", feature = "brick-audit"))]
    use crate::db::Package;
    use axum::{
        body::{Bytes, to_bytes},
        extract::{Path, Request},
        http::{StatusCode, header},
    };
    #[cfg(feature = "brick-audit")]
    use nexus_core::AuditBundle;
    #[cfg(feature = "brick-subject-review")]
    use nexus_core::ReviewBundle;
    use nexus_core::TrackConfig;
    #[cfg(any(
        feature = "brick-audit",
        feature = "brick-dandi",
        feature = "brick-disclosure"
    ))]
    use nexus_core::TrackKind;
    #[cfg(feature = "brick-disclosure")]
    use nexus_core::feedback::FeedbackRecord;
    #[cfg(any(feature = "brick-dandi", feature = "brick-disclosure"))]
    use nexus_core::json::MAX_MANIFEST_BYTES;
    #[cfg(feature = "brick-dandi")]
    use nexus_core::{DandisetMetadata, bundle::valid_dandiset};
    #[cfg(any(feature = "brick-subject-review", feature = "brick-audit"))]
    use nexus_core::{
        Upload,
        bundle::{WIRE_LIMIT, valid_sha},
    };
    #[cfg(any(
        feature = "brick-subject-review",
        feature = "brick-audit",
        feature = "brick-dandi",
        feature = "brick-disclosure"
    ))]
    use serde_json::Value;
    #[cfg(any(feature = "brick-subject-review", feature = "brick-audit"))]
    use serde_json::json;
    use std::sync::Arc;

    fn authorized(actor: &Actor, subject: Option<&str>) -> Result<()> {
        if !actor.permits_subject(subject) {
            Err(Error::Forbidden)
        } else {
            Ok(())
        }
    }

    async fn actor(app: &App, track: &TrackConfig, headers: &HeaderMap) -> Result<Actor> {
        let actor = app.auth()?.actor(headers).await?;
        if !actor.permits_track(&track.id) {
            return Err(Error::Forbidden);
        }
        Ok(actor)
    }

    async fn bytes(req: Request, limit: usize) -> Result<Bytes> {
        let content_type = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(';').next())
            .map(str::trim);
        if content_type != Some("application/json") {
            return Err(Error::Bad("expected application/json"));
        }
        to_bytes(req.into_body(), limit).await.map_err(|e| {
            let mut cause = std::error::Error::source(&e);
            while let Some(s) = cause {
                if s.is::<http_body_util::LengthLimitError>() {
                    return Error::TooLarge;
                }
                cause = s.source();
            }
            Error::Bad("invalid request body")
        })
    }

    #[cfg(feature = "brick-subject-review")]
    pub async fn review_put(
        State(app): State<App>,
        Path((track, id)): Path<(String, String)>,
        req: Request,
    ) -> Result<StatusCode> {
        let track = app.review_track(&track)?;
        put_bundle(&app, track, id, req).await
    }

    #[cfg(feature = "brick-audit")]
    pub async fn audit_put(
        State(app): State<App>,
        Path((track, id)): Path<(String, String)>,
        req: Request,
    ) -> Result<StatusCode> {
        let track = app.kind_track(&track, TrackKind::Audit)?;
        put_bundle(&app, track, id, req).await
    }

    #[cfg(any(feature = "brick-subject-review", feature = "brick-audit"))]
    async fn put_bundle(
        app: &App,
        track: &TrackConfig,
        id: String,
        req: Request,
    ) -> Result<StatusCode> {
        let actor = actor(app, track, req.headers()).await?;
        let spec = track.audit_spec();
        if spec.is_some() {
            authorized(&actor, None)?;
        }
        if !valid_sha(&id) {
            return Err(Error::Bad("invalid content identifier"));
        }
        let quota = Arc::clone(&app.uploads)
            .try_acquire_owned()
            .map_err(|_| Error::Unavailable)?;
        let raw = bytes(req, WIRE_LIMIT).await?;
        let (package, actor, _quota) = tokio::task::spawn_blocking(move || -> Result<_> {
            let package = match spec {
                #[cfg(feature = "brick-subject-review")]
                None => {
                    let upload = Upload::from_wire(&raw, "review")?;
                    let dandiset = upload.doc["dandiset"]["id"]
                        .as_str()
                        .ok_or(Error::Bad("missing Dandiset ID"))?;
                    authorized(&actor, Some(dandiset))?;
                    Package::Review(ReviewBundle::validate(&id, upload)?)
                }
                #[cfg(feature = "brick-audit")]
                Some(spec) => Package::Audit(AuditBundle::validate_for_track(
                    &spec,
                    &id,
                    Upload::from_wire(&raw, "manifest")?,
                )?),
                #[cfg(not(all(feature = "brick-subject-review", feature = "brick-audit")))]
                _ => return Err(Error::NotFound),
            };
            Ok((package, actor, quota))
        })
        .await
        .map_err(Error::internal)??;
        let new = app.store.put(actor.credential(), track, package).await?;
        Ok(receipt_status(new))
    }

    fn receipt_status(created: bool) -> StatusCode {
        if created {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        }
    }

    #[cfg(feature = "brick-subject-review")]
    pub async fn review_get(
        State(app): State<App>,
        Path((slug, id)): Path<(String, String)>,
        headers: HeaderMap,
    ) -> Result<Json<Value>> {
        let track = app.review_track(&slug)?;
        receipt(&app, track, id, headers, "review_id").await
    }

    #[cfg(feature = "brick-audit")]
    pub async fn audit_get(
        State(app): State<App>,
        Path((slug, id)): Path<(String, String)>,
        headers: HeaderMap,
    ) -> Result<Json<Value>> {
        let track = app.kind_track(&slug, TrackKind::Audit)?;
        receipt(&app, track, id, headers, "bundle_id").await
    }

    #[cfg(any(feature = "brick-subject-review", feature = "brick-audit"))]
    async fn receipt(
        app: &App,
        track: &TrackConfig,
        id: String,
        headers: HeaderMap,
        id_field: &str,
    ) -> Result<Json<Value>> {
        let actor = actor(app, track, &headers).await?;
        if !valid_sha(&id) {
            return Err(Error::NotFound);
        }
        let entry = app
            .store
            .entry(track, &id, false)
            .await?
            .ok_or(Error::NotFound)?;
        if entry.owner != actor.principal_id {
            return Err(Error::NotFound);
        }
        authorized(&actor, entry.dandiset_id.as_deref())?;
        Ok(Json(
            json!({id_field: id, "state": entry.state, "published_at": entry.published_at}),
        ))
    }

    #[cfg(feature = "brick-dandi")]
    pub async fn metadata(
        State(app): State<App>,
        Path((slug, id)): Path<(String, String)>,
        req: Request,
    ) -> Result<StatusCode> {
        let track = app.kind_track(&slug, TrackKind::Dandi)?;
        let actor = actor(&app, track, req.headers()).await?;
        if !valid_dandiset(&id) {
            return Err(Error::Bad("invalid Dandiset identifier"));
        }
        authorized(&actor, Some(&id))?;
        let quota = Arc::clone(&app.uploads)
            .try_acquire_owned()
            .map_err(|_| Error::Unavailable)?;
        let raw = bytes(req, MAX_MANIFEST_BYTES).await?;
        let (metadata, _quota) = tokio::task::spawn_blocking(move || -> Result<_> {
            Ok((
                DandisetMetadata::validate(&id, nexus_core::parse_json(&raw)?)?,
                quota,
            ))
        })
        .await
        .map_err(Error::internal)??;
        let created = app
            .store
            .put_metadata(actor.credential(), track, metadata)
            .await?;
        Ok(receipt_status(created))
    }

    #[cfg(feature = "brick-dandi")]
    pub async fn metadata_get(
        State(app): State<App>,
        Path((slug, id)): Path<(String, String)>,
        headers: HeaderMap,
    ) -> Result<Json<Value>> {
        let track = app.kind_track(&slug, TrackKind::Dandi)?;
        let actor = actor(&app, track, &headers).await?;
        if !valid_dandiset(&id) {
            return Err(Error::NotFound);
        }
        authorized(&actor, Some(&id))?;
        let metadata = app
            .store
            .metadata(track, &id, true)
            .await?
            .ok_or(Error::NotFound)?;
        Ok(Json(super::super::public::metadata_highlights(&metadata)))
    }

    #[cfg(feature = "brick-disclosure")]
    pub async fn feedback_get(
        State(app): State<App>,
        Path((slug, id)): Path<(String, String)>,
        headers: HeaderMap,
    ) -> Result<Json<Value>> {
        let browser = app
            .auth()?
            .browser(&headers)
            .await?
            .ok_or(Error::Unauthorized)?;
        if !browser.reviewer() {
            return Err(Error::Forbidden);
        }
        let track = app.disclosure_track(&slug)?;
        if id.contains('\0') {
            return Err(Error::NotFound);
        }
        let (_, doc) = app
            .store
            .feedback_record(track, &id)
            .await?
            .ok_or(Error::NotFound)?;
        Ok(Json(doc))
    }

    #[cfg(feature = "brick-disclosure")]
    pub async fn feedback(
        State(app): State<App>,
        Path((slug, id)): Path<(String, String)>,
        req: Request,
    ) -> Result<StatusCode> {
        let track = app.disclosure_track(&slug)?;
        let actor = actor(&app, track, req.headers()).await?;
        let quota = Arc::clone(&app.uploads)
            .try_acquire_owned()
            .map_err(|_| Error::Unavailable)?;
        let raw = bytes(req, MAX_MANIFEST_BYTES).await?;
        let kind = track.kind;
        let (record, timers, doc, _quota) = tokio::task::spawn_blocking(move || -> Result<_> {
            let doc = nexus_core::parse_json(&raw)?;
            if kind == TrackKind::Dandi && doc.get("dandiset_id").is_none() {
                return Err(Error::Bad("DANDI feedback requires dandiset_id"));
            }
            let (record, timers) = FeedbackRecord::validate(&doc, nexus_core::now())?;
            if record.feedback_id != id {
                return Err(Error::Bad("feedback identifier does not match"));
            }
            Ok((record, timers, doc, quota))
        })
        .await
        .map_err(Error::internal)??;
        authorized(&actor, Some(&record.subject_id))?;
        let created = app
            .store
            .put_feedback(actor.credential(), track, record, timers, doc)
            .await?;
        app.project_live_track(track).await?;
        app.refresh_highlights_after_write().await;
        Ok(receipt_status(created))
    }
}
