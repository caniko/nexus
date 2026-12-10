use super::*;
use axum::http::HeaderValue;
use futures_util::{FutureExt, StreamExt};
use nexus_core::{ALLOWED_HIGHLIGHTS_ORIGINS, HighlightsSnapshot, NexusConfig, bundle::Upload};
use nexus_server::{
    db::HighlightsInvalidation,
    highlights::{HighlightsCache, HighlightsSinkConfig},
    web::{App, RateLimit, router},
};
use std::{path::Path, time::Duration};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async,
    tungstenite::{Error as WsError, Message, client::IntoClientRequest},
};

const JSON: &str = "/api/public/v1/highlights";
const BIN: &str = "/api/public/v1/highlights.bin";
const WS: &str = "/api/public/v1/highlights/ws";
const PUBLISHED_AT: i64 = 1_750_000_000;
const PROJECTION_BUDGET: Duration = Duration::from_secs(10);

async fn snapshot(
    app: &Router,
    path: &str,
    cookie: Option<&str>,
) -> (HeaderValue, HighlightsSnapshot) {
    let response = get(app, path, cookie).await;
    assert_eq!(response.status(), StatusCode::OK);
    let tag = response.headers()[header::ETAG].clone();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-cache");
    assert_eq!(response.headers()[header::VARY], "Origin");
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        if path == JSON {
            "application/json"
        } else {
            "application/octet-stream"
        }
    );
    let raw = to_bytes(response.into_body(), 1_000_000).await.unwrap();
    assert_eq!(tag, format!("\"{}\"", sha256(&raw)));
    let decoded = if path == JSON {
        serde_json::from_slice(&raw).unwrap()
    } else {
        HighlightsSnapshot::from_postcard_bytes(&raw).unwrap()
    };
    (tag, decoded)
}

#[tokio::test]
async fn exact_cors_and_strong_representation_validators() {
    let (oidc, _provider) = mock_oidc().await;
    let app = app(Arc::new(MemoryStore::default()), &oidc, false).await;
    for path in [JSON, BIN] {
        let (tag, _) = snapshot(&app, path, None).await;
        let list = format!(
            "\"an,opaque,tag\", W/{}, \"another\"",
            tag.to_str().unwrap()
        );
        for (value, expected) in [
            ("*", StatusCode::NOT_MODIFIED),
            (tag.to_str().unwrap(), StatusCode::NOT_MODIFIED),
            (&list, StatusCode::NOT_MODIFIED),
            ("\"not-this-one\"", StatusCode::OK),
        ] {
            let response = send(
                &app,
                request(Method::GET, path)
                    .header(header::IF_NONE_MATCH, "\"unrelated\"")
                    .header(header::IF_NONE_MATCH, value)
                    .header(header::ACCEPT_ENCODING, "br, gzip"),
                Body::empty(),
            )
            .await;
            assert_eq!(response.status(), expected);
            assert_eq!(response.headers()[header::ETAG], tag);
            assert!(!response.headers().contains_key(header::CONTENT_ENCODING));
            assert!(
                !response
                    .headers()
                    .contains_key(header::ACCESS_CONTROL_EXPOSE_HEADERS)
            );
        }
        for (origin, allowed) in ALLOWED_HIGHLIGHTS_ORIGINS
            .into_iter()
            .map(|origin| (origin, true))
            .chain([
                ("https://evil.example", false),
                ("https://beloda.co.evil.com", false),
                ("http://beloda.co", false),
                ("http://127.0.0.1:8780", false),
                ("https://beloda.co/", false),
            ])
        {
            for (method, conditional) in [
                (Method::GET, false),
                (Method::GET, true),
                (Method::OPTIONS, false),
            ] {
                let mut req = request(method.clone(), path)
                    .header(header::ORIGIN, origin)
                    .header(header::AUTHORIZATION, "invalid and ignored");
                if conditional {
                    req = req.header(header::IF_NONE_MATCH, &tag);
                }
                if method == Method::OPTIONS {
                    req = req
                        .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
                        .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "If-None-Match");
                }
                let response = send(&app, req, Body::empty()).await;
                let h = response.headers();
                assert_eq!(h[header::VARY], "Origin");
                assert!(!h.contains_key(header::ACCESS_CONTROL_ALLOW_CREDENTIALS));
                if allowed && method == Method::GET {
                    assert_eq!(h[header::ACCESS_CONTROL_EXPOSE_HEADERS], "ETag");
                } else {
                    assert!(!h.contains_key(header::ACCESS_CONTROL_EXPOSE_HEADERS));
                }
                if allowed {
                    assert_eq!(h[header::ACCESS_CONTROL_ALLOW_ORIGIN], origin);
                    assert_eq!(h[header::ACCESS_CONTROL_ALLOW_METHODS], "GET, OPTIONS");
                } else {
                    assert!(!h.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
                    assert!(!h.contains_key(header::ACCESS_CONTROL_ALLOW_METHODS));
                }
                if method == Method::OPTIONS {
                    assert_eq!(
                        response.status(),
                        if allowed {
                            StatusCode::NO_CONTENT
                        } else {
                            StatusCode::FORBIDDEN
                        }
                    );
                    if allowed {
                        assert_eq!(h[header::ACCESS_CONTROL_ALLOW_HEADERS], "If-None-Match");
                        assert_eq!(h[header::ACCESS_CONTROL_MAX_AGE], "600");
                    }
                } else {
                    assert_eq!(
                        response.status(),
                        if conditional {
                            StatusCode::NOT_MODIFIED
                        } else {
                            StatusCode::OK
                        }
                    );
                    assert_eq!(h[header::CACHE_CONTROL], "no-cache");
                    assert_eq!(h[header::ETAG], tag);
                    if conditional {
                        assert!(
                            to_bytes(response.into_body(), 1_000_000)
                                .await
                                .unwrap()
                                .is_empty()
                        );
                    }
                }
            }
        }
    }
}

async fn seed_review(
    store: &dyn NexusStore,
    credential: Credential<'_>,
    track: &nexus_core::TrackConfig,
    upload: Upload,
    actions: &[Action],
    metadata: Option<&str>,
) -> String {
    let rid = id(&upload.doc);
    store
        .put(
            credential,
            track,
            Package::Review(ReviewBundle::validate(&rid, upload).unwrap()),
        )
        .await
        .unwrap();
    for &action in actions {
        store
            .moderate(
                credential,
                track,
                &rid,
                action,
                PUBLISHED_AT,
                PublicationApproval {
                    dandiset_meta_sha256: metadata,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
    }
    rid
}

async fn seed_audit(
    store: &dyn NexusStore,
    credential: Credential<'_>,
    track: &nexus_core::TrackConfig,
    upload: Upload,
    published_at: Option<i64>,
) -> String {
    let aid = id(&upload.doc);
    let bundle =
        AuditBundle::validate_for_track(&track.audit_spec().unwrap(), &aid, upload).unwrap();
    store
        .put(credential, track, Package::Audit(bundle))
        .await
        .unwrap();
    if let Some(at) = published_at {
        store
            .moderate(
                credential,
                track,
                &aid,
                Action::Publish,
                at,
                PublicationApproval::default(),
            )
            .await
            .unwrap();
    }
    aid
}

fn append_file(upload: &mut Upload, path: &str, kind: &str, bytes: &[u8]) {
    upload.doc["files"].as_array_mut().unwrap().push(json!({
        "path": path, "kind": kind, "sha256": sha256(bytes), "size_bytes": bytes.len(),
    }));
    upload.files.insert(path.into(), bytes.into());
    upload.doc["files"]
        .as_array_mut()
        .unwrap()
        .sort_by(|a, b| a["path"].as_str().cmp(&b["path"].as_str()));
}

fn republished_feedback(label: &str, links: &[&str], units: i64) -> Value {
    let stamp = "2026-01-04T00:00:00Z";
    let subject = json!({"review_ids": links, "quoted_finding_ids": []});
    json!({
        "schema_version": "1", "feedback_id": label, "dandiset_id": "000123",
        "review_ids": subject["review_ids"], "quoted_finding_ids": [],
        "channel": "email", "status": "republished", "published_at": stamp, "units_corrected": units,
        "events": [{"at": stamp, "status": "republished", "actor": "reviewer", "subject": subject}]
    })
}

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

async fn ws_connect(address: &str, query: &str, origin: Option<&str>) -> Result<Socket, WsError> {
    let mut request = format!("ws://{address}{WS}{query}")
        .into_client_request()
        .unwrap();
    if let Some(origin) = origin {
        request
            .headers_mut()
            .insert(header::ORIGIN, origin.parse().unwrap());
    }
    connect_async(request).await.map(|(socket, _)| socket)
}

async fn frame(socket: &mut Socket, binary: bool) -> HighlightsSnapshot {
    let message = tokio::time::timeout(Duration::from_secs(5), socket.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    match (message, binary) {
        (Message::Text(json), false) => serde_json::from_str(json.as_str()).unwrap(),
        (Message::Binary(bin), true) => HighlightsSnapshot::from_postcard_bytes(&bin).unwrap(),
        (other, _) => panic!("wrong highlights frame: {other:?}"),
    }
}

async fn assert_file_snapshot(dir: &Path, snapshot: &HighlightsSnapshot) {
    let json = snapshot.to_json_bytes().unwrap();
    let bin = snapshot.to_postcard_bytes().unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            // Another publish may briefly hold its temp file in the directory, so
            // wait for the final two-file state instead of racing it.
            if tokio::fs::read(dir.join("highlights.json"))
                .await
                .is_ok_and(|bytes| bytes == json)
                && tokio::fs::read(dir.join("highlights.bin"))
                    .await
                    .is_ok_and(|bytes| bytes == bin)
                && std::fs::read_dir(dir).is_ok_and(|entries| entries.count() == 2)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("directory sink did not publish the expected snapshot");
    assert_eq!(std::fs::read_dir(dir).unwrap().count(), 2);
}

async fn publication_lifecycle(
    store: Arc<dyn NexusStore>,
    peer_store: Arc<dyn NexusStore>,
    pg: Option<&sqlx::PgPool>,
) {
    let principal = store
        .provision_principal("highlights-owner", "test://issuer", "highlights-owner")
        .await
        .unwrap();
    let credential = Credential::principal(&principal.id);
    let mut optional_only = track("phemus", nexus_core::TrackKind::Audit, false);
    optional_only.optional_kinds.push("metrics_json".into());
    let mut audit = audit_fixture();
    append_file(&mut audit, "optional.json", "metrics_json", b"not JSON");
    let optional_id = seed_audit(
        &*store,
        credential,
        &optional_only,
        audit,
        Some(PUBLISHED_AT),
    )
    .await;
    let optional_snapshot = store
        .public_highlights(
            std::slice::from_ref(&optional_only),
            "http://127.0.0.1:8780",
            PROJECTION_BUDGET,
        )
        .await
        .unwrap();
    assert_eq!(optional_snapshot.recent[0].id, optional_id);
    assert_eq!(optional_snapshot.tracks.phemus.metric_tables_verified, 0);
    optional_only.metric_tables.push("optional.json".into());
    let reconfigured = store
        .public_highlights(&[optional_only], "http://127.0.0.1:8780", PROJECTION_BUDGET)
        .await
        .unwrap();
    assert_eq!(reconfigured.recent[0].id, optional_id);
    assert_eq!(reconfigured.tracks.phemus.metric_tables_verified, 0);

    let mut audits = AUDITS.clone();
    audits.optional_kinds.push("metrics_csv".into());
    audits.metric_tables.push("verified.json".into());
    let mut disabled = track("disabled", nexus_core::TrackKind::Dandi, false);
    disabled.enabled = false;
    let mut other_audits = audits.clone();
    other_audits.id = "other-audits".into();
    let other_reviews = track("other-reviews", nexus_core::TrackKind::Dandi, false);
    let mut config = NexusConfig {
        tracks: vec![
            REVIEWS.clone(),
            audits.clone(),
            disabled.clone(),
            other_audits.clone(),
            other_reviews.clone(),
        ],
        ..NexusConfig::default()
    };
    config.site.public_origin = "https://nexus.example.test".into();
    let metadata = metadata(json!({}));
    let meta_id = id(&metadata);
    store
        .put_metadata(
            credential,
            &REVIEWS,
            DandisetMetadata::validate("000123", metadata.clone()).unwrap(),
        )
        .await
        .unwrap();

    let older_upload = review_fixture("000123");
    let older = seed_review(
        &*store,
        credential,
        &REVIEWS,
        older_upload.clone(),
        &[Action::Accept, Action::Publish],
        Some(&meta_id),
    )
    .await;
    let mut replacement = older_upload;
    replacement.doc["supersedes"] = json!(older);
    replacement.doc["findings"][0]["human_verified"] = json!(false);
    replacement.doc["assets"][1] = json!({
        "asset_id": "asset-two", "path": "two.nwb", "size_bytes": 50, "encoding": "hdf5",
        "open_status": "failed", "pin_verification": "published_version",
    });
    let replacement = seed_review(
        &*store,
        credential,
        &REVIEWS,
        replacement,
        &[Action::Accept, Action::Publish],
        Some(&meta_id),
    )
    .await;
    let mut live = metadata;
    live["name"] = json!("private live title");
    store
        .put_metadata(
            credential,
            &REVIEWS,
            DandisetMetadata::validate("000123", live).unwrap(),
        )
        .await
        .unwrap();

    let mut future = review_fixture("000123");
    future.doc["supersedes"] = json!(replacement);
    future.doc["unique_metadata"] = json!({"draft": true});
    let pending = seed_review(&*store, credential, &REVIEWS, future, &[], None).await;
    let rejected = seed_review(
        &*store,
        credential,
        &REVIEWS,
        review_fixture("000124"),
        &[Action::Reject],
        None,
    )
    .await;
    let accepted = seed_review(
        &*store,
        credential,
        &REVIEWS,
        review_fixture("000125"),
        &[Action::Accept],
        None,
    )
    .await;
    let held = seed_review(
        &*store,
        credential,
        &REVIEWS,
        review_fixture("000126"),
        &[Action::Accept],
        None,
    )
    .await;
    let disabled_review = seed_review(
        &*store,
        credential,
        &disabled,
        review_fixture("000127"),
        &[Action::Accept, Action::Publish],
        None,
    )
    .await;
    let unrelated_review = seed_review(
        &*store,
        credential,
        &other_reviews,
        review_fixture("000128"),
        &[Action::Accept, Action::Publish],
        None,
    )
    .await;

    let mut audit = audit_fixture();
    append_file(
        &mut audit,
        "verified.json",
        "metrics_json",
        b"{\"secret\":99}",
    );
    let mut with_moat = audit.clone();
    append_file(
        &mut with_moat,
        "report/moat_metrics.csv",
        "metrics_csv",
        b"metric,val\nbytecode_unique_hashes,74\nbytecode_cluster_size_2,1\nsecret_key,3\n",
    );
    let moat = seed_audit(
        &*store,
        credential,
        &audits,
        with_moat,
        Some(PUBLISHED_AT - 1),
    )
    .await;
    let newest_audit = seed_audit(
        &*store,
        credential,
        &audits,
        audit.clone(),
        Some(PUBLISHED_AT + 1),
    )
    .await;
    audit.doc["title"] = json!("Private audit");
    append_file(
        &mut audit,
        "moat_metrics.csv",
        "metrics_csv",
        b"metric,val\nbytecode_unique_hashes,999\n",
    );
    let unrelated_audit = seed_audit(
        &*store,
        credential,
        &other_audits,
        audit.clone(),
        Some(PUBLISHED_AT + 2),
    )
    .await;
    let draft_audit = seed_audit(&*store, credential, &audits, audit, None).await;

    let dir = tempfile::tempdir().unwrap();
    let (oidc, _provider) = mock_oidc().await;
    let app = configured_app(store.clone(), &oidc, false, config, RateLimit::default())
        .await
        .with_highlights_sinks(HighlightsSinkConfig {
            directory: Some(dir.path().join("public")),
            ..HighlightsSinkConfig::default()
        })
        .unwrap();
    app.refresh_highlights().await.unwrap();
    let http = router(app.clone());
    let (cookie, csrf) = session(&http, &oidc).await;
    let token = oidc.jwt(|_| {});
    let (old_json, initial) = snapshot(&http, JSON, None).await;
    let (old_bin, bin) = snapshot(&http, BIN, None).await;
    assert_ne!(old_json, old_bin);
    assert_eq!(initial, bin);

    let private_feedback = republished_feedback("private-fix", &[&replacement, &pending], 999);
    assert_eq!(
        put(
            &http,
            "/api/v1/reviews/feedback/private-fix",
            &token,
            &private_feedback
        )
        .await,
        201
    );
    let draft_feedback = json!({
        "schema_version":"1", "feedback_id":"draft-hold", "dandiset_id":"000126",
        "review_ids":[held], "quoted_finding_ids":[], "channel":"email", "status":"drafted",
        "events":[{"at":"2026-01-01T00:00:00Z","status":"drafted","actor":"reviewer"}],
    });
    assert_eq!(
        form(
            &http,
            "/admin/reviews/feedback",
            &cookie,
            &[("csrf", &csrf), ("record", &draft_feedback.to_string())]
        )
        .await
        .status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        form(
            &http,
            &format!("/admin/reviews/reviews/{held}/state"),
            &cookie,
            &[("csrf", &csrf), ("action", "publish")]
        )
        .await
        .status(),
        StatusCode::CONFLICT,
    );
    assert_eq!(
        snapshot(&http, JSON, Some(&cookie)).await,
        (old_json, initial.clone())
    );
    assert_eq!(
        snapshot(&http, BIN, Some(&cookie)).await,
        (old_bin, initial.clone())
    );
    assert_eq!(
        initial
            .recent
            .iter()
            .map(|r| r.id.as_str())
            .collect::<Vec<_>>(),
        [&newest_audit, &replacement, &moat]
    );
    for private_id in [
        &older,
        &pending,
        &accepted,
        &rejected,
        &held,
        &disabled_review,
        &draft_audit,
        &unrelated_review,
        &unrelated_audit,
    ] {
        assert!(!initial.recent.iter().any(|entry| &entry.id == private_id));
    }
    let review = &initial.recent[1];
    assert_eq!(review.title, "Pinned metadata");
    assert!(!review.human_verified);
    assert_eq!(
        review.url,
        format!("https://nexus.example.test/reviews/reviews/{replacement}")
    );
    assert!(review.published_at.ends_with('Z'));
    assert_eq!(initial.schema_version, 1);
    assert_eq!(initial.portfolio.datasets_reviewed, 1);
    assert_eq!(initial.portfolio.assets_reviewed, 2);
    assert_eq!(initial.portfolio.published_findings, 1);
    assert_eq!(initial.portfolio.human_verified_findings, 0);
    assert_eq!(initial.portfolio.audit_bundles_published, 2);
    let sorrel = &initial.tracks.sorrel;
    assert_eq!(
        (
            sorrel.published_count,
            sorrel.assets_opened,
            sorrel.assets_total
        ),
        (1, 1, 2)
    );
    assert_eq!((sorrel.republished_fixes, sorrel.units_corrected), (0, 0));
    let phemus = &initial.tracks.phemus;
    assert_eq!(
        (phemus.published_count, phemus.metric_tables_verified),
        (2, 2)
    );
    assert_eq!(
        phemus.metrics,
        [("bytecode_unique_hashes".into(), 74.0)].into()
    );
    let public_dir = dir.path().join("public");
    assert_file_snapshot(&public_dir, &initial).await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let server = tokio::spawn(axum::serve(listener, http.clone()).into_future());
    for (query, origin, status) in [
        ("?format=xml", None, StatusCode::BAD_REQUEST),
        (
            "?format=json",
            Some("https://evil.example"),
            StatusCode::FORBIDDEN,
        ),
        (
            "?format=bin",
            Some("https://beloda.co.evil.com"),
            StatusCode::FORBIDDEN,
        ),
        (
            "",
            Some("https://nexus.example.test"),
            StatusCode::FORBIDDEN,
        ),
    ] {
        let WsError::Http(response) = ws_connect(&address, query, origin).await.unwrap_err() else {
            panic!("expected WebSocket handshake rejection");
        };
        assert_eq!(response.status(), status);
    }
    let mut json_ws = ws_connect(&address, "", None).await.unwrap();
    let mut bin_ws = ws_connect(&address, "?format=bin", Some("https://raven.beloda.co"))
        .await
        .unwrap();
    assert_eq!(frame(&mut json_ws, false).await, initial);
    assert_eq!(frame(&mut bin_ws, true).await, initial);

    let peer = configured_app(
        peer_store,
        &oidc,
        false,
        app.config().clone(),
        RateLimit::default(),
    )
    .await;
    peer.refresh_highlights().await.unwrap();
    let peer_http = router(peer);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let peer_server = tokio::spawn(axum::serve(listener, peer_http.clone()).into_future());
    let mut peer_ws = ws_connect(&address, "", Some("https://beloda.co"))
        .await
        .unwrap();
    assert_eq!(frame(&mut peer_ws, false).await.recent, initial.recent);

    let public_feedback = republished_feedback("public-fix", &[&older, &replacement], 12);
    assert_eq!(
        put(
            &http,
            "/api/v1/reviews/feedback/public-fix",
            &token,
            &public_feedback
        )
        .await,
        201
    );
    let (json_tag, published) = snapshot(&http, JSON, None).await;
    let (bin_tag, _) = snapshot(&http, BIN, None).await;
    assert_eq!(
        (
            published.tracks.sorrel.republished_fixes,
            published.tracks.sorrel.units_corrected
        ),
        (1, 12)
    );
    assert_eq!(frame(&mut json_ws, false).await, published);
    assert_eq!(frame(&mut bin_ws, true).await, published);
    let peer_published = frame(&mut peer_ws, false).await;
    assert_eq!(peer_published.tracks, published.tracks);
    let (peer_tag, peer_snapshot) = snapshot(&peer_http, JSON, None).await;
    assert_eq!(peer_snapshot, peer_published);
    assert!(peer_snapshot.recent.iter().any(|r| r.id == replacement));
    let peer_conditional_get = || {
        send(
            &peer_http,
            request(Method::GET, JSON).header(header::IF_NONE_MATCH, &peer_tag),
            Body::empty(),
        )
    };
    assert_eq!(
        peer_conditional_get().await.status(),
        StatusCode::NOT_MODIFIED
    );

    let mut no_disclosure = REVIEWS.clone();
    no_disclosure.disclosure = false;
    let without_disclosure = store
        .public_highlights(
            &[no_disclosure],
            &app.config().site.public_origin,
            PROJECTION_BUDGET,
        )
        .await
        .unwrap();
    let sorrel = without_disclosure.tracks.sorrel;
    assert_eq!(sorrel.published_count, 1);
    assert_eq!((sorrel.republished_fixes, sorrel.units_corrected), (0, 0));

    if let Some(pg) = pg {
        let terminated: Vec<bool> = sqlx::query_scalar(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity
             WHERE application_name = 'nexus-highlights-peer'
               AND query LIKE 'LISTEN %nexus_public_highlights%'",
        )
        .fetch_all(pg)
        .await
        .unwrap();
        assert_eq!(terminated, [true]);
        assert!(frame(&mut peer_ws, false).await.recent.is_empty());
        assert_eq!(
            peer_conditional_get().await.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    let withdrawal = format!("/admin/reviews/reviews/{replacement}/state");
    assert_eq!(
        form(
            &http,
            &withdrawal,
            &cookie,
            &[("csrf", &csrf), ("action", "unpublish")]
        )
        .await
        .status(),
        StatusCode::SEE_OTHER
    );
    for (path, old_tag) in [(JSON, json_tag), (BIN, bin_tag)] {
        let response = send(
            &http,
            request(Method::GET, path).header(header::IF_NONE_MATCH, &old_tag),
            Body::empty(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_ne!(response.headers()[header::ETAG], old_tag);
    }
    let (before_audit_json, withdrawn) = snapshot(&http, JSON, None).await;
    let (before_audit_bin, _) = snapshot(&http, BIN, None).await;
    assert!(!withdrawn.recent.iter().any(|r| r.id == replacement));
    assert!(
        withdrawn
            .recent
            .iter()
            .any(|r| r.id == older && r.human_verified)
    );
    assert_eq!(withdrawn.portfolio.human_verified_findings, 1);
    assert_eq!(withdrawn.tracks.sorrel.units_corrected, 0);
    assert_eq!(withdrawn.tracks.sorrel.republished_fixes, 0);
    assert_eq!(frame(&mut json_ws, false).await, withdrawn);
    assert_eq!(frame(&mut bin_ws, true).await, withdrawn);
    let mut peer_withdrawn = frame(&mut peer_ws, false).await;
    if pg.is_some() && peer_withdrawn.recent.iter().any(|r| r.id == replacement) {
        // The listener may reconnect just before the withdrawal commits.
        peer_withdrawn = frame(&mut peer_ws, false).await;
    }
    assert_eq!(peer_withdrawn.recent, withdrawn.recent);
    let response = peer_conditional_get().await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_ne!(response.headers()[header::ETAG], peer_tag);
    let peer_body: HighlightsSnapshot =
        serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(peer_body, peer_withdrawn);
    peer_server.abort();

    let audit_state = format!("/admin/audits/bundles/{moat}/publish");
    assert_eq!(
        form(
            &http,
            &audit_state,
            &cookie,
            &[("csrf", &csrf), ("action", "unpublish")]
        )
        .await
        .status(),
        StatusCode::SEE_OTHER
    );
    for (path, tag) in [(JSON, before_audit_json), (BIN, before_audit_bin)] {
        let response = send(
            &http,
            request(Method::GET, path).header(header::IF_NONE_MATCH, &tag),
            Body::empty(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_ne!(response.headers()[header::ETAG], tag);
    }
    let (_, withdrawn_audit) = snapshot(&http, BIN, None).await;
    assert!(!withdrawn_audit.recent.iter().any(|r| r.id == moat));
    assert!(withdrawn_audit.tracks.phemus.metrics.is_empty());
    assert_eq!(withdrawn_audit.tracks.phemus.metric_tables_verified, 1);
    assert_eq!(frame(&mut json_ws, false).await, withdrawn_audit);
    assert_eq!(frame(&mut bin_ws, true).await, withdrawn_audit);
    assert_file_snapshot(&public_dir, &withdrawn_audit).await;

    assert_eq!(
        form(
            &http,
            &audit_state,
            &cookie,
            &[("csrf", &csrf), ("action", "publish")]
        )
        .await
        .status(),
        StatusCode::SEE_OTHER
    );
    let (_, republished_audit) = snapshot(&http, JSON, None).await;
    assert_eq!(
        republished_audit.tracks.phemus.metrics["bytecode_unique_hashes"],
        74.0
    );
    assert_eq!(frame(&mut json_ws, false).await, republished_audit);
    assert_eq!(frame(&mut bin_ws, true).await, republished_audit);
    assert_file_snapshot(&public_dir, &republished_audit).await;

    // An out-of-band write also invalidates the warm cache without a request.
    store
        .moderate(
            credential,
            &audits,
            &draft_audit,
            Action::Publish,
            now() + 1,
            PublicationApproval::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        store
            .public_highlights(
                &app.config().tracks,
                &app.config().site.public_origin,
                PROJECTION_BUDGET,
            )
            .await
            .unwrap()
            .tracks
            .phemus
            .published_count,
        3
    );
    let refreshed = frame(&mut json_ws, false).await;
    assert_eq!(
        refreshed.tracks.phemus.metrics["bytecode_unique_hashes"],
        999.0
    );
    assert_eq!(snapshot(&http, JSON, None).await.1, refreshed);
    assert_eq!(frame(&mut bin_ws, true).await, refreshed);
    assert_file_snapshot(&public_dir, &refreshed).await;
    server.abort();
}

#[tokio::test]
async fn memory_publication_lifecycle() {
    let store = Arc::new(MemoryStore::default());
    publication_lifecycle(store.clone(), store, None).await;
}

#[tokio::test]
async fn static_router_does_not_serve_highlights() {
    let http =
        router(App::new_static(Arc::new(MemoryStore::default()), NexusConfig::default()).unwrap());
    for path in [JSON, BIN] {
        assert_eq!(get(&http, path, None).await.status(), StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
#[ignore = "requires a fresh disposable PostgreSQL database in NEXUS_TEST_DATABASE_URL"]
async fn postgres_publication_lifecycle() {
    use sqlx::{Connection, PgConnection};

    let url = std::env::var("NEXUS_TEST_DATABASE_URL").unwrap();
    let store = Arc::new(PgStore::connect(&url).await.unwrap());
    store.migrate().await.unwrap();
    let options: sqlx::postgres::PgConnectOptions = url.parse().unwrap();
    let peer_pool = sqlx::postgres::PgPoolOptions::new()
        .connect_with(options.application_name("nexus-highlights-peer"))
        .await
        .unwrap();
    publication_lifecycle(
        store.clone(),
        Arc::new(PgStore::from_pool(peer_pool)),
        Some(&store.pool),
    )
    .await;

    let (oidc, _provider) = mock_oidc().await;
    let app = configured_app(
        store.clone(),
        &oidc,
        false,
        NexusConfig::default(),
        RateLimit::default(),
    )
    .await
    .with_highlights_cache(Arc::new(
        HighlightsCache::default().with_projection_timeout(Duration::from_millis(250)),
    ))
    .unwrap();
    let http = router(app.clone());
    app.refresh_highlights().await.unwrap();
    let (_, warm) = snapshot(&http, JSON, None).await;

    let mut blocker = PgConnection::connect(&url).await.unwrap();
    let mut reviews_blocker = PgConnection::connect(&url).await.unwrap();
    let reviews_lock = "LOCK TABLE reviews IN ACCESS EXCLUSIVE MODE";
    let audit_lock = "LOCK TABLE audit_bundles IN ACCESS EXCLUSIVE MODE";
    for (lock, attempts) in [
        (reviews_lock, store.pool.options().get_max_connections() + 1),
        (audit_lock, 1),
    ] {
        let mut tx = blocker.begin().await.unwrap();
        sqlx::query(lock).execute(&mut *tx).await.unwrap();
        for attempt in 1..=attempts {
            let result = if lock == audit_lock {
                // Spend part of the projection budget before reaching the blocked audit query.
                let mut reviews_tx = reviews_blocker.begin().await.unwrap();
                sqlx::query(reviews_lock)
                    .execute(&mut *reviews_tx)
                    .await
                    .unwrap();
                let (result, ()) = tokio::join!(app.refresh_highlights(), async {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    reviews_tx.rollback().await.unwrap();
                });
                result
            } else {
                app.refresh_highlights().await
            };
            let error = result.unwrap_err();
            assert!(
                format!("{error:#}").contains("statement timeout"),
                "{lock}: projection {attempt} did not hit PostgreSQL's statement timeout: {error:#}"
            );
            assert_eq!(
                get(&http, JSON, None).await.status(),
                StatusCode::SERVICE_UNAVAILABLE
            );
        }
        store.ready().await.unwrap();

        tx.rollback().await.unwrap();
        app.refresh_highlights().await.unwrap();
        let (_, recovered) = snapshot(&http, JSON, None).await;
        assert_eq!(recovered.recent, warm.recent);
    }
}

#[derive(Default)]
pub(super) struct FailingStore {
    inner: MemoryStore,
    invalidations: std::sync::Mutex<Option<tokio::sync::mpsc::Receiver<HighlightsInvalidation>>>,
    failing: std::sync::atomic::AtomicBool,
    failed: tokio::sync::Notify,
    attempts: std::sync::atomic::AtomicUsize,
    release_retry: Option<tokio::sync::Notify>,
    stall_refresh: Option<(
        usize,
        tokio::sync::Notify,
        tokio::sync::watch::Receiver<bool>,
    )>,
}

// This test only exercises the projection; unexpected store calls should fail the test.
macro_rules! highlights_only_store {
    ($($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => {
        #[async_trait::async_trait]
        impl NexusStore for FailingStore {
            $(
                async fn $name(&self, $($arg: $ty),*) -> nexus_server::db::Result<$ret> {
                    unreachable!(stringify!($name))
                }
            )*

            fn highlights_invalidations(
                &self,
            ) -> tokio::sync::mpsc::Receiver<HighlightsInvalidation> {
                self.invalidations
                    .lock()
                    .unwrap()
                    .take()
                    .unwrap_or_else(|| self.inner.highlights_invalidations())
            }

            async fn public_highlights(
                &self,
                tracks: &[nexus_core::TrackConfig],
                origin: &str,
                timeout: Duration,
            ) -> nexus_server::db::Result<HighlightsSnapshot> {
                let attempt = self.attempts.fetch_add(1, Ordering::Relaxed);
                if self.failing.load(Ordering::Relaxed) {
                    self.failed.notify_one();
                    if attempt > 0 && let Some(release) = &self.release_retry {
                        release.notified().await;
                    }
                    if self.failing.load(Ordering::Relaxed) {
                        return Err(StoreError::Backend(anyhow::anyhow!("store unavailable")));
                    }
                }
                let snapshot = self.inner.public_highlights(tracks, origin, timeout).await?;
                if let Some((stall_at, entered, release)) = &self.stall_refresh
                    && attempt >= *stall_at
                {
                    entered.notify_one();
                    release.clone().wait_for(|&released| released).await.unwrap();
                }
                Ok(snapshot)
            }
        }
    };
}

highlights_only_store! {
    ready() -> ();
    principal_by_subject(_issuer: &str, _subject: &str) -> Option<nexus_server::db::Principal>;
    principal(_id: &str) -> Option<nexus_server::db::Principal>;
    provision_principal(_id: &str, _issuer: &str, _subject: &str) -> nexus_server::db::Principal;
    disable(_actor: Credential<'_>, _id: &str, _now: i64) -> ();
    create_session(_value: nexus_server::db::Session, _now: i64) -> ();
    session(_id: &str) -> Option<nexus_server::db::Session>;
    delete_session(_id: &str) -> ();
    list_sessions(_principal_id: &str, _now: i64) -> Vec<nexus_server::db::SessionInfo>;
    delete_other_session(_principal_id: &str, _current: &str, _target: &str, _now: i64) -> bool;
    delete_other_sessions(_principal_id: &str, _current: &str) -> u64;
    create_token(_actor: Credential<'_>, _token: Token) -> ();
    token(_id: &str) -> Option<Token>;
    touch_token_last_used(_id: &str, _now: i64, _min_interval_secs: i64) -> ();
    tokens(_principal: &str) -> Vec<Token>;
    all_tokens() -> Vec<Token>;
    list_principals() -> Vec<nexus_server::db::Principal>;
    admin_principal_page(_q: &str, _page: u32, _page_size: usize) -> nexus_server::db::AdminPage<nexus_server::db::Principal>;
    admin_token_page(_query: &nexus_server::db::AdminTokenQuery<'_>) -> nexus_server::db::AdminPage<(Token, Option<String>)>;
    admin_review_page(_query: &nexus_server::db::AdminEntryQuery<'_>) -> nexus_server::db::AdminPage<nexus_server::db::Entry>;
    admin_audit_page(_query: &nexus_server::db::AdminEntryQuery<'_>) -> nexus_server::db::AdminPage<nexus_server::db::Entry>;
    enable_principal(_actor: Credential<'_>, _id: &str) -> ();
    revoke_token(_actor: Credential<'_>, _id: &str, _now: i64, _admin: bool) -> ();
    begin_token_reconciliation() -> Box<dyn nexus_server::db::TokenReconcileSession + '_>;
    put(_credential: Credential<'_>, _track: &nexus_core::TrackConfig, _value: Package) -> bool;
    entries(_track: &nexus_core::TrackConfig, _public: bool, _dandiset: Option<&str>) -> Vec<nexus_server::db::Entry>;
    entry(_track: &nexus_core::TrackConfig, _id: &str, _public: bool) -> Option<nexus_server::db::Entry>;
    moderate(_actor: Credential<'_>, _track: &nexus_core::TrackConfig, _id: &str, _action: Action, _now: i64, _approval: PublicationApproval<'_>) -> ();
    metadata(_track: &nexus_core::TrackConfig, _id: &str, _public: bool) -> Option<Value>;
    put_metadata(_credential: Credential<'_>, _track: &nexus_core::TrackConfig, _metadata: DandisetMetadata) -> bool;
    artifact(_track: &nexus_core::TrackConfig, _sha: &str, _public: bool) -> Option<nexus_server::db::Blob>;
    put_feedback(_credential: Credential<'_>, _track: &nexus_core::TrackConfig, _record: FeedbackRecord, _timers: nexus_core::feedback::Timers, _doc: Value) -> bool;
    feedback(_track: &nexus_core::TrackConfig, _dandiset: Option<&str>, _public: bool) -> Vec<Value>;
    feedback_record(_track: &nexus_core::TrackConfig, _id: &str) -> Option<(String, Value)>;
    public_results(_track: &nexus_core::TrackConfig, _limit: Option<i64>, _offset: i64) -> Vec<nexus_server::db::ResultRow>;
    public_impact(_track: &nexus_core::TrackConfig) -> Value;
}

async fn published_review(store: &MemoryStore) -> (String, String) {
    publish_review_fixture(store, review_fixture("000123")).await
}

async fn publish_review_fixture(store: &MemoryStore, fixture: Upload) -> (String, String) {
    let principal = store
        .provision_principal("owner", "test://issuer", "owner")
        .await
        .unwrap();
    let credential = Credential::principal(&principal.id);
    let metadata = metadata(json!({}));
    let meta_id = id(&metadata);
    store
        .put_metadata(
            credential,
            &REVIEWS,
            DandisetMetadata::validate("000123", metadata).unwrap(),
        )
        .await
        .unwrap();
    let review = seed_review(
        store,
        credential,
        &REVIEWS,
        fixture,
        &[Action::Accept, Action::Publish],
        Some(&meta_id),
    )
    .await;
    (principal.id, review)
}

#[tokio::test]
async fn memory_watcher_retracts_review_withdrawn_before_subscription() {
    let inner = MemoryStore::default();
    let (owner, review) = published_review(&inner).await;
    let (tx_a, rx_a) = tokio::sync::mpsc::channel(1);
    let store = Arc::new(FailingStore {
        inner,
        invalidations: std::sync::Mutex::new(Some(rx_a)),
        failing: false.into(),
        failed: tokio::sync::Notify::new(),
        attempts: 0.into(),
        release_retry: None,
        stall_refresh: None,
    });
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(
        HighlightsCache::configured(HighlightsSinkConfig {
            directory: Some(dir.path().into()),
            ..HighlightsSinkConfig::default()
        })
        .unwrap()
        .with_projection_timeout(Duration::from_millis(250)),
    );
    let (oidc, _provider) = mock_oidc().await;
    let make_app = || {
        configured_app(
            store.clone(),
            &oidc,
            false,
            NexusConfig::default(),
            RateLimit::default(),
        )
    };
    let app_a = router(
        make_app()
            .await
            .with_highlights_cache(cache.clone())
            .unwrap(),
    );
    tx_a.send(HighlightsInvalidation::Refresh).await.unwrap();
    let warm = snapshot(&app_a, JSON, None).await.1;
    assert_eq!(warm.recent[0].id, review);
    assert_file_snapshot(dir.path(), &warm).await;
    let files = ["highlights.json", "highlights.bin"].map(|name| dir.path().join(name));
    let read_files = || files.each_ref().map(|path| std::fs::read(path).unwrap());
    let warm_files = read_files();

    store
        .inner
        .moderate(
            Credential::principal(&owner),
            &REVIEWS,
            &review,
            Action::Unpublish,
            PUBLISHED_AT + 1,
            PublicationApproval::default(),
        )
        .await
        .unwrap();
    let (tx_b, rx_b) = tokio::sync::mpsc::channel(1);
    assert!(store.invalidations.lock().unwrap().replace(rx_b).is_none());
    store.attempts.store(0, Ordering::Relaxed);
    let app_b = make_app()
        .await
        .with_highlights_cache(cache.clone())
        .unwrap();
    tx_a.send(HighlightsInvalidation::Refresh).await.unwrap();
    assert_eq!(
        get(&app_a, JSON, None).await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );

    let http = router(app_b.clone());
    assert_eq!(
        get(&http, JSON, None).await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let server = tokio::spawn(axum::serve(listener, http.clone()).into_future());
    assert!(matches!(
        ws_connect(&address, "", None).await,
        Err(WsError::Http(response)) if response.status() == StatusCode::SERVICE_UNAVAILABLE
    ));
    assert_eq!(
        app_b.refresh_highlights().await.unwrap_err().to_string(),
        "timed out waiting for public highlights listener subscription"
    );
    assert_eq!(store.attempts.load(Ordering::Relaxed), 0);
    assert_eq!(read_files(), warm_files);

    tx_b.send(HighlightsInvalidation::Refresh).await.unwrap();
    let (_, retracted) = snapshot(&http, JSON, None).await;
    assert!(retracted.recent.is_empty());
    assert_eq!(retracted.tracks.sorrel.published_count, 0);
    assert_file_snapshot(dir.path(), &retracted).await;
    drop(app_a);
    assert_eq!(snapshot(&http, JSON, None).await.1, retracted);

    server.abort();
    let _ = server.await;
    let owner = app_b.highlights_owner();
    drop((http, app_b));
    assert_eq!(
        cache
            .wait_listener_confirmed(owner)
            .await
            .unwrap_err()
            .to_string(),
        "public highlights refresh superseded"
    );
}

#[tokio::test]
async fn superseded_app_cannot_project_or_drain_replacement_highlights() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(
        HighlightsCache::configured(HighlightsSinkConfig {
            directory: Some(dir.path().into()),
            ..HighlightsSinkConfig::default()
        })
        .unwrap(),
    );
    let (oidc, _provider) = mock_oidc().await;
    let make_app = |store: Arc<dyn NexusStore>| {
        configured_app(
            store,
            &oidc,
            false,
            NexusConfig::default(),
            RateLimit::default(),
        )
    };
    let inner_a = MemoryStore::default();
    let (_, review_a) = published_review(&inner_a).await;
    let (tx_a, rx_a) = tokio::sync::mpsc::channel(1);
    let store_a = Arc::new(FailingStore {
        inner: inner_a,
        invalidations: std::sync::Mutex::new(Some(rx_a)),
        failing: false.into(),
        failed: tokio::sync::Notify::new(),
        attempts: 0.into(),
        release_retry: None,
        stall_refresh: None,
    });
    let app_a = make_app(store_a.clone())
        .await
        .with_highlights_cache(cache.clone())
        .unwrap();
    let http_a = router(app_a.clone());
    tx_a.send(HighlightsInvalidation::Refresh).await.unwrap();
    let (_, warm) = snapshot(&http_a, JSON, None).await;
    assert_eq!(warm.recent[0].id, review_a);
    assert_file_snapshot(dir.path(), &warm).await;

    let inner_b = MemoryStore::default();
    let mut fixture = review_fixture("000123");
    fixture.doc["unique_metadata"] = json!({"replacement": true});
    let (owner_b, review_b) = publish_review_fixture(&inner_b, fixture).await;
    assert_ne!(review_a, review_b);
    let (tx_b, rx_b) = tokio::sync::mpsc::channel(1);
    let (release, stall) = tokio::sync::watch::channel(false);
    let store_b = Arc::new(FailingStore {
        inner: inner_b,
        invalidations: std::sync::Mutex::new(Some(rx_b)),
        failing: false.into(),
        failed: tokio::sync::Notify::new(),
        attempts: 0.into(),
        release_retry: None,
        stall_refresh: Some((0, tokio::sync::Notify::new(), stall)),
    });
    let app_b = make_app(store_b.clone())
        .await
        .with_highlights_cache(cache)
        .unwrap();
    let http_b = router(app_b.clone());
    tx_b.send(HighlightsInvalidation::Refresh).await.unwrap();
    let (_, entered, _) = store_b.stall_refresh.as_ref().unwrap();
    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .expect("replacement listener did not confirm and enter its first projection");
    let attempts_a = store_a.attempts.load(Ordering::Relaxed);
    let stale = tokio::time::timeout(Duration::from_secs(1), get(&http_a, JSON, None))
        .await
        .expect("superseded router waited for the replacement projection");
    assert_eq!(stale.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(store_a.attempts.load(Ordering::Relaxed), attempts_a);
    release.send_replace(true);
    let (_, replacement) = snapshot(&http_b, JSON, None).await;
    assert_eq!(replacement.recent.len(), 1);
    assert_eq!(replacement.recent[0].id, review_b);
    assert_file_snapshot(dir.path(), &replacement).await;

    app_a.drain_highlights_sinks().await;
    store_b
        .inner
        .moderate(
            Credential::principal(&owner_b),
            &REVIEWS,
            &review_b,
            Action::Unpublish,
            PUBLISHED_AT + 1,
            PublicationApproval::default(),
        )
        .await
        .unwrap();
    app_b.refresh_highlights().await.unwrap();
    let (_, withdrawn) = snapshot(&http_b, JSON, None).await;
    assert!(withdrawn.recent.is_empty());
    assert_file_snapshot(dir.path(), &withdrawn).await;
}

#[tokio::test]
async fn drained_highlights_cache_cannot_be_claimed() {
    let cache = Arc::new(HighlightsCache::default());
    let make_app =
        || App::new_static(Arc::new(MemoryStore::default()), NexusConfig::default()).unwrap();
    let app_a = make_app().with_highlights_cache(cache.clone()).unwrap();
    app_a.drain_highlights_sinks().await;

    let error = make_app()
        .with_highlights_cache(cache)
        .err()
        .expect("drained cache must reject a new owner");
    assert_eq!(error.to_string(), "highlights cache is draining or drained");
}

#[tokio::test]
async fn startup_waits_for_listener_before_publishing_snapshots() {
    use HighlightsInvalidation::{Disconnected, Refresh};

    let (oidc, _provider) = mock_oidc().await;
    for signal in [None, Some(Disconnected), Some(Refresh)] {
        let inner = MemoryStore::default();
        let (_, review) = published_review(&inner).await;
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        let store = Arc::new(FailingStore {
            inner,
            invalidations: std::sync::Mutex::new(Some(rx)),
            failing: false.into(),
            failed: tokio::sync::Notify::new(),
            attempts: 0.into(),
            release_retry: None,
            stall_refresh: None,
        });
        let dir = tempfile::tempdir().unwrap();
        let json = dir.path().join("highlights.json");
        let bin = dir.path().join("highlights.bin");
        std::fs::write(&json, b"existing JSON").unwrap();
        std::fs::write(&bin, b"existing binary").unwrap();
        let assert_unchanged = || {
            assert_eq!(std::fs::read(&json).unwrap(), b"existing JSON");
            assert_eq!(std::fs::read(&bin).unwrap(), b"existing binary");
        };
        let cache = Arc::new(
            HighlightsCache::configured(HighlightsSinkConfig {
                directory: Some(dir.path().into()),
                ..HighlightsSinkConfig::default()
            })
            .unwrap()
            .with_projection_timeout(if signal.is_some() {
                Duration::from_secs(5)
            } else {
                Duration::from_millis(100)
            }),
        );
        let app = configured_app(
            store.clone(),
            &oidc,
            false,
            NexusConfig::default(),
            RateLimit::default(),
        )
        .await
        .with_highlights_cache(cache.clone())
        .unwrap();
        let mut startup = tokio::spawn({
            let app = app.clone();
            async move { app.initialize_highlights().await }
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(25), &mut startup)
                .await
                .is_err(),
            "startup returned before listener confirmation"
        );
        assert_unchanged();
        assert_eq!(store.attempts.load(Ordering::Relaxed), 0);

        if let Some(signal) = signal {
            tx.send(signal).await.unwrap();
        }
        let result = startup.await.unwrap();
        cache
            .drain_sinks(app.highlights_owner(), Duration::from_secs(5))
            .await;
        if signal == Some(Refresh) {
            result.unwrap();
            let json: HighlightsSnapshot =
                serde_json::from_slice(&std::fs::read(json).unwrap()).unwrap();
            let bin =
                HighlightsSnapshot::from_postcard_bytes(&std::fs::read(bin).unwrap()).unwrap();
            assert_eq!(json.recent[0].id, review);
            assert_eq!(json, bin);
        } else {
            let expected = if signal.is_none() {
                "timed out waiting for public highlights listener subscription"
            } else {
                "public highlights listener disconnected"
            };
            assert_eq!(result.unwrap_err().to_string(), expected);
            assert_unchanged();
        }
    }
}

#[tokio::test]
async fn lazy_highlights_waits_for_listener_before_publishing_snapshots() {
    let inner = MemoryStore::default();
    let (_, review) = published_review(&inner).await;
    let (tx, rx) = tokio::sync::mpsc::channel(1);
    let store = Arc::new(FailingStore {
        inner,
        invalidations: std::sync::Mutex::new(Some(rx)),
        failing: false.into(),
        failed: tokio::sync::Notify::new(),
        attempts: 0.into(),
        release_retry: None,
        stall_refresh: None,
    });
    let dir = tempfile::tempdir().unwrap();
    let cache = HighlightsCache::configured(HighlightsSinkConfig {
        directory: Some(dir.path().into()),
        ..HighlightsSinkConfig::default()
    })
    .unwrap()
    .with_projection_timeout(Duration::from_millis(100));
    let (oidc, _provider) = mock_oidc().await;
    let app = configured_app(
        store.clone(),
        &oidc,
        false,
        NexusConfig::default(),
        RateLimit::default(),
    )
    .await
    .with_highlights_cache(Arc::new(cache))
    .unwrap();

    assert_eq!(
        app.refresh_highlights().await.unwrap_err().to_string(),
        "timed out waiting for public highlights listener subscription"
    );
    assert!(store.invalidations.lock().unwrap().is_none());
    let http = router(app);
    assert_eq!(
        get(&http, JSON, None).await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let server = tokio::spawn(axum::serve(listener, http.clone()).into_future());
    assert!(matches!(
        ws_connect(&address, "", None).await,
        Err(WsError::Http(response)) if response.status() == StatusCode::SERVICE_UNAVAILABLE
    ));
    assert_eq!(store.attempts.load(Ordering::Relaxed), 0);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);

    tx.send(HighlightsInvalidation::Refresh).await.unwrap();
    let (_, published) = snapshot(&http, JSON, None).await;
    assert_eq!(published.recent[0].id, review);
    assert_file_snapshot(dir.path(), &published).await;
    server.abort();
}

#[tokio::test]
async fn listener_disconnect_during_startup_preserves_snapshots() {
    let inner = MemoryStore::default();
    let (_, review) = published_review(&inner).await;
    let published = inner
        .public_highlights(
            std::slice::from_ref(&*REVIEWS),
            "https://nexus.example.test",
            PROJECTION_BUDGET,
        )
        .await
        .unwrap();
    assert_eq!(published.recent[0].id, review);
    let dir = tempfile::tempdir().unwrap();
    let json = dir.path().join("highlights.json");
    let bin = dir.path().join("highlights.bin");
    let json_bytes = published.to_json_bytes().unwrap();
    let bin_bytes = published.to_postcard_bytes().unwrap();
    std::fs::write(&json, &json_bytes).unwrap();
    std::fs::write(&bin, &bin_bytes).unwrap();

    let (tx, rx) = tokio::sync::mpsc::channel(1);
    let (_release, stall) = tokio::sync::watch::channel(false);
    let store = Arc::new(FailingStore {
        inner,
        invalidations: std::sync::Mutex::new(Some(rx)),
        failing: false.into(),
        failed: tokio::sync::Notify::new(),
        attempts: 0.into(),
        release_retry: None,
        stall_refresh: Some((0, tokio::sync::Notify::new(), stall)),
    });
    let cache = Arc::new(
        HighlightsCache::configured(HighlightsSinkConfig {
            directory: Some(dir.path().into()),
            ..HighlightsSinkConfig::default()
        })
        .unwrap(),
    );
    let (oidc, _provider) = mock_oidc().await;
    let app = configured_app(
        store.clone(),
        &oidc,
        false,
        NexusConfig::default(),
        RateLimit::default(),
    )
    .await
    .with_highlights_cache(cache.clone())
    .unwrap();
    let (_, entered, _) = store.stall_refresh.as_ref().unwrap();
    let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(app.initialize_highlights(), async {
            tx.send(HighlightsInvalidation::Refresh).await.unwrap();
            entered.notified().await;
            tx.send(HighlightsInvalidation::Disconnected).await.unwrap();
        })
    })
    .await
    .expect("disconnect did not cancel initial projection");
    let error = result.unwrap_err();
    assert!(
        matches!(
            error.to_string().as_str(),
            "public highlights refresh superseded" | "public highlights listener disconnected"
        ),
        "{error}"
    );
    cache
        .drain_sinks(app.highlights_owner(), Duration::from_secs(5))
        .await;
    assert_eq!(std::fs::read(json).unwrap(), json_bytes);
    assert_eq!(std::fs::read(bin).unwrap(), bin_bytes);
}

#[tokio::test]
async fn listener_disconnect_retracts_during_listener_refresh() {
    retracts_during_warm_refresh(RefreshFailure::ListenerDisconnect).await;
}

#[tokio::test]
async fn listener_disconnect_retracts_during_local_refresh() {
    retracts_during_warm_refresh(RefreshFailure::LocalDisconnect).await;
}

#[tokio::test]
async fn projection_timeout_retracts_and_retries_with_listener_connected() {
    retracts_during_warm_refresh(RefreshFailure::Timeout).await;
}

#[derive(Clone, Copy)]
enum RefreshFailure {
    ListenerDisconnect,
    LocalDisconnect,
    Timeout,
}

async fn retracts_during_warm_refresh(failure: RefreshFailure) {
    use HighlightsInvalidation::{Disconnected, Refresh};

    let inner = MemoryStore::default();
    let (owner, review) = published_review(&inner).await;
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    tx.send(Refresh).await.unwrap();
    let (release, stall) = tokio::sync::watch::channel(false);
    let store = Arc::new(FailingStore {
        inner,
        invalidations: std::sync::Mutex::new(Some(rx)),
        failing: false.into(),
        failed: tokio::sync::Notify::new(),
        attempts: 0.into(),
        release_retry: None,
        stall_refresh: Some((1, tokio::sync::Notify::new(), stall)),
    });
    let dir = tempfile::tempdir().unwrap();
    let cache = HighlightsCache::configured(HighlightsSinkConfig {
        directory: Some(dir.path().into()),
        ..HighlightsSinkConfig::default()
    })
    .unwrap();
    let timed_out = matches!(failure, RefreshFailure::Timeout);
    let cache = if timed_out {
        cache.with_projection_timeout(Duration::from_millis(100))
    } else {
        cache
    };
    let (oidc, _provider) = mock_oidc().await;
    let app = configured_app(
        store.clone(),
        &oidc,
        false,
        NexusConfig::default(),
        RateLimit::default(),
    )
    .await
    .with_highlights_cache(Arc::new(cache))
    .unwrap();
    let http = router(app.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let server = tokio::spawn(axum::serve(listener, http.clone()).into_future());
    let (tag, warm) = snapshot(&http, JSON, None).await;
    assert_eq!(warm.recent[0].id, review);
    assert_file_snapshot(dir.path(), &warm).await;
    let mut ws = ws_connect(&address, "", None).await.unwrap();
    assert_eq!(frame(&mut ws, false).await, warm);
    let conditional = || {
        send(
            &http,
            request(Method::GET, JSON).header(header::IF_NONE_MATCH, &tag),
            Body::empty(),
        )
    };
    assert_eq!(conditional().await.status(), StatusCode::NOT_MODIFIED);

    let withdraw = || {
        store.inner.moderate(
            Credential::principal(&owner),
            &REVIEWS,
            &review,
            Action::Unpublish,
            PUBLISHED_AT + 1,
            PublicationApproval::default(),
        )
    };
    let audit = if timed_out {
        withdraw().await.unwrap();
        Some(
            seed_audit(
                &store.inner,
                Credential::principal(&owner),
                &AUDITS,
                audit_fixture(),
                Some(PUBLISHED_AT),
            )
            .await,
        )
    } else {
        None
    };
    let local_refresh = if matches!(failure, RefreshFailure::LocalDisconnect) {
        let app = app.clone();
        Some(tokio::spawn(async move { app.refresh_highlights().await }))
    } else {
        tx.send(Refresh).await.unwrap();
        None
    };
    let (_, entered, _) = store.stall_refresh.as_ref().unwrap();
    tokio::time::timeout(Duration::from_secs(5), entered.notified())
        .await
        .expect("warm projection did not stall");

    if !timed_out {
        tx.send(Disconnected).await.unwrap();
    }
    let retraction = frame(&mut ws, false).await;
    assert!(retraction.recent.is_empty());
    assert_eq!(retraction.tracks.sorrel.published_count, 0);
    assert_eq!(
        conditional().await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_file_snapshot(dir.path(), &retraction).await;
    if timed_out {
        let WsError::Http(response) = ws_connect(&address, "", None).await.unwrap_err() else {
            panic!("expected WebSocket handshake rejection");
        };
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
    if let Some(refresh) = local_refresh {
        let error = tokio::time::timeout(Duration::from_secs(5), refresh)
            .await
            .expect("disconnect did not cancel local projection")
            .unwrap()
            .unwrap_err();
        assert!(error.to_string().contains("refresh superseded"));
    }
    release.send_replace(true);
    if !timed_out {
        assert!(app.refresh_highlights().await.is_err());
        assert_eq!(
            conditional().await.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(store.attempts.load(Ordering::Relaxed), 2);
        withdraw().await.unwrap();
        tx.send(Refresh).await.unwrap();
    }
    let recovered = frame(&mut ws, false).await;
    assert_eq!(
        recovered.recent.first().map(|item| &item.id),
        audit.as_ref()
    );
    assert_eq!(recovered.recent.len(), usize::from(timed_out));
    assert_eq!(recovered.tracks.sorrel.published_count, 0);
    let response = conditional().await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_ne!(response.headers()[header::ETAG], tag);
    let body = to_bytes(response.into_body(), 1_000_000).await.unwrap();
    assert_eq!(
        serde_json::from_slice::<HighlightsSnapshot>(&body).unwrap(),
        recovered
    );
    assert_file_snapshot(dir.path(), &recovered).await;
    server.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn serve_startup_failure_clears_public_files_under_restrictive_umask() {
    use std::os::unix::{fs::PermissionsExt, process::CommandExt};

    let store = MemoryStore::default();
    let (_, review) = published_review(&store).await;
    let stale = store
        .public_highlights(
            std::slice::from_ref(&*REVIEWS),
            "https://nexus.example.test",
            PROJECTION_BUDGET,
        )
        .await
        .unwrap();
    assert_eq!(stale.recent[0].id, review);
    let dir = tempfile::tempdir().unwrap();
    let existing = dir.path().join("existing");
    std::fs::create_dir(&existing).unwrap();
    std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o770)).unwrap();
    let malformed = dir.path().join("malformed.toml");
    std::fs::write(&malformed, "[site\n").unwrap();
    let key = dir.path().join("session-key");
    std::fs::write(&key, [b'k'; 32]).unwrap();
    let short_key = dir.path().join("short-key");
    std::fs::write(&short_key, b"k").unwrap();
    let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!(
        "postgresql://postgres@{}/postgres",
        socket.local_addr().unwrap()
    );
    drop(socket);
    let socket = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let wildcard = socket.local_addr().unwrap();
    let loopback = format!("127.0.0.1:{}", wildcard.port());
    let wildcard = wildcard.to_string();
    drop(socket);
    let new_parent = dir.path().join("new");
    for (snapshot_dir, args, key, config, env, error, dir_mode) in [
        (
            &existing,
            &["--listen", wildcard.as_str(), "--typo"][..],
            &key,
            None,
            &[][..],
            Some("unexpected argument '--typo'"),
            0o770,
        ),
        (
            &existing,
            &["--memory"][..],
            &key,
            Some(malformed),
            &[][..],
            Some("invalid Nexus TOML"),
            0o770,
        ),
        (
            &existing,
            &["--database-url", url.as_str()][..],
            &key,
            None,
            &[][..],
            Some("pool timed out"),
            0o770,
        ),
        (
            &new_parent.join("nested"),
            &["--memory"][..],
            &short_key,
            None,
            &[][..],
            Some("session signing key must be at least 32 bytes"),
            0o755,
        ),
        (
            &existing,
            &["--memory", "--listen", "not-a-socket-addr"][..],
            &key,
            None,
            &[][..],
            Some("not-a-socket-addr"),
            0o770,
        ),
        (
            &existing,
            &["--memory"][..],
            &key,
            None,
            &[("NEXUS_PUBLIC_SNAPSHOT_S3_ACCESS_KEY_ID", "only-id")][..],
            Some("S3 signing requires both an access key ID and a secret key"),
            0o770,
        ),
        (
            &existing,
            &["--memory"][..],
            &key,
            None,
            &[(
                "NEXUS_NATS_URL",
                "nats://user:CANARY_SECRET_999@127.0.0.1:badport",
            )][..],
            Some("invalid snapshot NATS URL"),
            0o770,
        ),
        (
            &existing,
            &["--memory"][..],
            &key,
            None,
            &[(
                "NEXUS_PUBLIC_SNAPSHOT_S3_URL",
                "https://user:CANARY_SECRET_999@127.0.0.1:badport",
            )][..],
            Some("invalid snapshot S3 URL"),
            0o770,
        ),
        (&existing, &["--help"][..], &key, None, &[][..], None, 0o770),
    ] {
        if snapshot_dir == &existing {
            std::fs::write(
                snapshot_dir.join("highlights.json"),
                stale.to_json_bytes().unwrap(),
            )
            .unwrap();
            std::fs::write(
                snapshot_dir.join("highlights.bin"),
                stale.to_postcard_bytes().unwrap(),
            )
            .unwrap();
        }
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_nexus-server"));
        command.env_clear().env("NEXUS_LISTEN", &loopback);
        if let Some(config) = config {
            command.env("NEXUS_CONFIG", config);
        }
        command
            .envs(env.iter().copied())
            .arg("serve")
            .args(args)
            .args([
                "--issuer",
                "https://oidc.example.test",
                "--public-url",
                "https://nexus.example.test",
                "--session-key-file",
            ])
            .arg(key)
            .arg("--public-snapshot-dir")
            .arg(snapshot_dir);
        // SAFETY: umask is a syscall and changes only the child process after fork.
        unsafe {
            command.pre_exec(|| {
                rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
                Ok(())
            });
        }
        let output = command.output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("CANARY_SECRET_999"), "{stderr}");
        let json = snapshot_dir.join("highlights.json");
        let bin = snapshot_dir.join("highlights.bin");
        let Some(error) = error else {
            assert!(output.status.success(), "{stderr}");
            assert_eq!(std::fs::read(json).unwrap(), stale.to_json_bytes().unwrap());
            assert_eq!(
                std::fs::read(bin).unwrap(),
                stale.to_postcard_bytes().unwrap()
            );
            continue;
        };
        assert!(!output.status.success(), "{stderr}");
        assert!(stderr.contains(error), "{stderr}");
        let empty: HighlightsSnapshot =
            serde_json::from_slice(&std::fs::read(&json).unwrap()).unwrap();
        assert!(empty.recent.is_empty());
        assert_eq!(empty.tracks.sorrel.published_count, 0);
        assert_eq!(
            HighlightsSnapshot::from_postcard_bytes(&std::fs::read(&bin).unwrap()).unwrap(),
            empty
        );
        let mode =
            |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode(&json), 0o644);
        assert_eq!(mode(&bin), 0o644);
        assert_eq!(mode(snapshot_dir), dir_mode);
    }
    assert_eq!(
        std::fs::metadata(new_parent).unwrap().permissions().mode() & 0o7777,
        0o755
    );

    let blocked = dir.path().join("blocked");
    std::fs::create_dir_all(blocked.join("highlights.json")).unwrap();
    let bin = blocked.join("highlights.bin");
    std::fs::write(&bin, stale.to_postcard_bytes().unwrap()).unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_nexus-server"))
        .env_clear()
        .env("NEXUS_LISTEN", &loopback)
        .env("NEXUS_PUBLIC_SNAPSHOT_DIR", &blocked)
        .args(["serve", "--listen", "not-a-socket-addr"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("not-a-socket-addr"), "{stderr}");
    assert!(
        stderr.contains("warning: public highlights directory sink cleanup failed:"),
        "{stderr}"
    );
    let empty = HighlightsSnapshot::from_postcard_bytes(&std::fs::read(bin).unwrap()).unwrap();
    assert!(empty.recent.is_empty());
    assert_eq!(empty.tracks.sorrel.published_count, 0);
}

#[test]
fn ephemeral_listen_startup_errors_preserve_snapshots() {
    let dir = tempfile::tempdir().unwrap();
    let malformed = dir.path().join("malformed.toml");
    std::fs::write(&malformed, "[site\n").unwrap();
    let json = dir.path().join("highlights.json");
    let bin = dir.path().join("highlights.bin");
    std::fs::write(&json, b"existing JSON").unwrap();
    std::fs::write(&bin, b"existing binary").unwrap();

    let fixed = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .to_string();
    for (args, error) in [
        (&[][..], "invalid Nexus TOML"),
        (&["--listen", fixed.as_str()][..], "invalid Nexus TOML"),
        (&["--typo"][..], "unexpected argument '--typo'"),
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_nexus-server"))
            .env_clear()
            .env("NEXUS_LISTEN", "127.0.0.1:0")
            .env("NEXUS_CONFIG", &malformed)
            .env("NEXUS_PUBLIC_SNAPSHOT_DIR", dir.path())
            .arg("serve")
            .args(args)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{stderr}");
        assert!(stderr.contains(error), "{stderr}");
        assert_eq!(std::fs::read(&json).unwrap(), b"existing JSON");
        assert_eq!(std::fs::read(&bin).unwrap(), b"existing binary");
    }
}

#[test]
fn startup_errors_preserve_default_listener_snapshots_with_explicit_listen() {
    let Ok(_listener) = std::net::TcpListener::bind("127.0.0.1:8780") else {
        return;
    };
    let free = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .to_string();
    let dir = tempfile::tempdir().unwrap();
    let malformed = dir.path().join("malformed.toml");
    std::fs::write(&malformed, "[site\n").unwrap();
    let json = dir.path().join("highlights.json");
    let bin = dir.path().join("highlights.bin");
    std::fs::write(&json, b"existing JSON").unwrap();
    std::fs::write(&bin, b"existing binary").unwrap();

    for (args, error) in [
        (&[][..], "invalid Nexus TOML"),
        (&["--typo"][..], "unexpected argument '--typo'"),
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_nexus-server"))
            .env_clear()
            .env("NEXUS_CONFIG", &malformed)
            .env("NEXUS_PUBLIC_SNAPSHOT_DIR", dir.path())
            .args(["serve", "--listen", &free])
            .args(args)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{stderr}");
        assert!(stderr.contains(error), "{stderr}");
        assert_eq!(std::fs::read(&json).unwrap(), b"existing JSON");
        assert_eq!(std::fs::read(&bin).unwrap(), b"existing binary");
    }
}

#[test]
fn empty_nexus_listen_env_uses_default_address_in_cli() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_nexus-server"))
        .env_clear()
        .env("NEXUS_LISTEN", "")
        // The default loopback origin is only valid for insecure local development.
        .env("NEXUS_DEV_INSECURE_COOKIES", "1")
        .args(["serve", "--memory"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(!stderr.contains("invalid value ''"), "{stderr}");
    assert!(
        stderr.contains("Address already in use")
            || stderr.contains("session_key credential is required"),
        "{stderr}"
    );
}

#[tokio::test]
async fn duplicate_serve_preserves_live_snapshots() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let store = MemoryStore::default();
    let (_, review) = published_review(&store).await;
    let published = store
        .public_highlights(
            std::slice::from_ref(&*REVIEWS),
            "https://nexus.example.test",
            PROJECTION_BUDGET,
        )
        .await
        .unwrap();
    assert_eq!(published.recent[0].id, review);
    let dir = tempfile::tempdir().unwrap();
    let json = dir.path().join("highlights.json");
    let bin = dir.path().join("highlights.bin");
    let json_bytes = published.to_json_bytes().unwrap();
    let bin_bytes = published.to_postcard_bytes().unwrap();
    std::fs::write(&json, &json_bytes).unwrap();
    std::fs::write(&bin, &bin_bytes).unwrap();

    let malformed = dir.path().join("malformed.toml");
    std::fs::write(&malformed, "[site\n").unwrap();
    let free = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .to_string();
    let inline = format!("--listen={address}");
    let ipv6 = TcpListener::bind("[::1]:0").await.ok();
    let ipv6_addrs = ipv6.as_ref().map(|listener| {
        let addr = listener.local_addr().unwrap();
        (addr.to_string(), format!("0.0.0.0:{}", addr.port()))
    });
    let unclaimable = "[fe80::1]:8780";
    let bind_error = TcpListener::bind(unclaimable)
        .await
        .unwrap_err()
        .to_string();
    let cases = [
        (unclaimable, vec![], bind_error.as_str()),
        (
            unclaimable,
            vec!["--listen", free.as_str()],
            "invalid Nexus TOML",
        ),
        (unclaimable, vec!["--typo"], "unexpected argument '--typo'"),
        (
            address.as_str(),
            vec!["--listen", address.as_str()],
            "Address already in use",
        ),
        (
            address.as_str(),
            vec!["--listen", free.as_str()],
            "invalid Nexus TOML",
        ),
        (
            address.as_str(),
            vec!["--typo"],
            "unexpected argument '--typo'",
        ),
        (address.as_str(), vec!["--listen"], "a value is required"),
        (
            address.as_str(),
            vec!["--listen", "not-an-addr"],
            "invalid value",
        ),
        (
            address.as_str(),
            vec!["--listen", "127.0.0.1:0", "--typo"],
            "unexpected argument '--typo'",
        ),
        (
            "127.0.0.1:0",
            vec!["--listen", address.as_str(), "--listen", "127.0.0.1:0"],
            "cannot be used multiple times",
        ),
        (
            "127.0.0.1:0",
            vec![inline.as_str(), "--listen", "127.0.0.1:0"],
            "cannot be used multiple times",
        ),
    ];
    let ipv6_case = ipv6_addrs.as_ref().map(|(addr, wildcard)| {
        (
            addr.as_str(),
            vec!["--listen", wildcard.as_str(), "--typo"],
            "unexpected argument '--typo'",
        )
    });
    for (listen_env, args, error) in cases.into_iter().chain(ipv6_case) {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_nexus-server"))
            .env_clear()
            .env("NEXUS_LISTEN", listen_env)
            .env("NEXUS_CONFIG", &malformed)
            .args(["serve", "--public-snapshot-dir"])
            .arg(dir.path())
            .args(args)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{stderr}");
        assert!(stderr.contains(error), "{stderr}");
        assert_eq!(std::fs::read(&json).unwrap(), json_bytes);
        assert_eq!(std::fs::read(&bin).unwrap(), bin_bytes);
    }
}

#[tokio::test]
async fn failed_refresh_recovers_on_active_websocket_without_http_requests() {
    let inner = MemoryStore::default();
    let principal = inner
        .provision_principal("owner", "test://issuer", "owner")
        .await
        .unwrap();
    let id = seed_audit(
        &inner,
        Credential::principal(&principal.id),
        &AUDITS,
        audit_fixture(),
        Some(PUBLISHED_AT),
    )
    .await;
    let store = Arc::new(FailingStore {
        inner,
        invalidations: Default::default(),
        failing: false.into(),
        failed: tokio::sync::Notify::new(),
        attempts: 0.into(),
        release_retry: None,
        stall_refresh: None,
    });
    let (oidc, _provider) = mock_oidc().await;
    let app = configured_app(
        store.clone(),
        &oidc,
        false,
        NexusConfig::default(),
        RateLimit::default(),
    )
    .await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let server = tokio::spawn(axum::serve(listener, router(app.clone())).into_future());
    let mut ws = ws_connect(&address, "", None).await.unwrap();
    assert_eq!(frame(&mut ws, false).await.recent[0].id, id);

    store.failing.store(true, Ordering::Relaxed);
    assert!(app.refresh_highlights().await.is_err());
    let empty = frame(&mut ws, false).await;
    assert!(empty.recent.is_empty());
    assert_eq!(empty.portfolio.audit_bundles_published, 0);
    // Observe both the foreground failure and a failed background attempt before recovery.
    for _ in 0..2 {
        tokio::time::timeout(Duration::from_secs(5), store.failed.notified())
            .await
            .unwrap();
    }
    store.failing.store(false, Ordering::Relaxed);
    let recovered = frame(&mut ws, false).await;
    assert_eq!(recovered.recent[0].id, id);
    assert_eq!(recovered.portfolio.audit_bundles_published, 1);
    server.abort();
}

#[tokio::test]
async fn cold_start_clears_sink_and_requests_do_not_retry_failed_projection() {
    let inner = MemoryStore::default();
    let principal = inner
        .provision_principal("owner", "test://issuer", "owner")
        .await
        .unwrap();
    let id = seed_audit(
        &inner,
        Credential::principal(&principal.id),
        &AUDITS,
        audit_fixture(),
        Some(PUBLISHED_AT),
    )
    .await;
    let stale = inner
        .public_highlights(
            std::slice::from_ref(&*AUDITS),
            "https://nexus.example.test",
            PROJECTION_BUDGET,
        )
        .await
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("highlights.json"),
        stale.to_json_bytes().unwrap(),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("highlights.bin"),
        stale.to_postcard_bytes().unwrap(),
    )
    .unwrap();

    let store = Arc::new(FailingStore {
        inner,
        invalidations: Default::default(),
        failing: true.into(),
        failed: tokio::sync::Notify::new(),
        attempts: 0.into(),
        release_retry: Some(tokio::sync::Notify::new()),
        stall_refresh: None,
    });
    let (oidc, _provider) = mock_oidc().await;
    let app = configured_app(
        store.clone(),
        &oidc,
        false,
        NexusConfig::default(),
        RateLimit::default(),
    )
    .await
    .with_highlights_sinks(HighlightsSinkConfig {
        directory: Some(dir.path().into()),
        ..HighlightsSinkConfig::default()
    })
    .unwrap();
    let http = router(app);
    for _ in 0..2 {
        tokio::time::timeout(Duration::from_secs(5), store.failed.notified())
            .await
            .unwrap();
    }
    let empty = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let bytes = tokio::fs::read(dir.path().join("highlights.json"))
                .await
                .unwrap();
            let snapshot: HighlightsSnapshot = serde_json::from_slice(&bytes).unwrap();
            if snapshot.recent.is_empty() {
                break snapshot;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("stale directory snapshot was not cleared");
    assert_eq!(empty.portfolio.audit_bundles_published, 0);
    assert_file_snapshot(dir.path(), &empty).await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let server = tokio::spawn(axum::serve(listener, http.clone()).into_future());
    // The worker is holding the refresh lock; requests must not wait for it or query the store.
    tokio::time::timeout(Duration::from_secs(2), async {
        for path in [JSON, BIN, JSON, BIN] {
            let response = get(&http, path, None).await;
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert!(!response.headers().contains_key(header::ETAG));
            let body = to_bytes(response.into_body(), 1024).await.unwrap();
            assert!(!String::from_utf8_lossy(&body).contains(&id));
        }
        let WsError::Http(response) = ws_connect(&address, "", None).await.unwrap_err() else {
            panic!("expected WebSocket handshake rejection");
        };
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    })
    .await
    .unwrap();
    assert_eq!(store.attempts.load(Ordering::Relaxed), 2);

    store.failing.store(false, Ordering::Relaxed);
    store.release_retry.as_ref().unwrap().notify_one();
    let recovered = tokio::time::timeout(Duration::from_secs(5), async {
        while get(&http, JSON, None).await.status() == StatusCode::SERVICE_UNAVAILABLE {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        snapshot(&http, JSON, None).await.1
    })
    .await
    .unwrap();
    assert_eq!(recovered.recent[0].id, id);
    assert_file_snapshot(dir.path(), &recovered).await;
    assert_eq!(store.attempts.load(Ordering::Relaxed), 2);
    server.abort();
}

#[test]
fn rejects_remote_plaintext_nats_credentials_and_invalid_s3_signing_config() {
    let configure = |config| {
        App::new_static(Arc::new(MemoryStore::default()), NexusConfig::default())
            .unwrap()
            .with_highlights_sinks(config)
    };
    let error = configure(HighlightsSinkConfig {
        nats_url: Some("nats://user:pass@192.0.2.1:4222".into()),
        ..HighlightsSinkConfig::default()
    })
    .err()
    .expect("accepted plaintext NATS credentials for a non-loopback IP");
    assert!(error.to_string().contains("require a loopback peer"));

    for (region, key, secret) in [
        ("", "valid", "valid"),
        ("us-east-1/evil", "valid", "valid"),
        ("us-east-1", "bad/id", "valid"),
        ("us-east-1", "bad\nid", "valid"),
        ("us-east-1", "valid", "bad\nsecret"),
    ] {
        assert!(
            configure(HighlightsSinkConfig {
                s3_url: Some("https://s3.example.test/bucket".into()),
                s3_region: Some(region.into()),
                s3_access_key_id: Some(key.into()),
                s3_secret_access_key: Some(secret.into()),
                ..HighlightsSinkConfig::default()
            })
            .is_err()
        );
    }
}

#[tokio::test]
async fn websocket_connection_limit_releases_permit_on_close() {
    let (oidc, _provider) = mock_oidc().await;
    let app = configured_app(
        Arc::new(MemoryStore::default()),
        &oidc,
        false,
        NexusConfig::default(),
        RateLimit::new(1_000, 512).unwrap(),
    )
    .await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let server = tokio::spawn(axum::serve(listener, router(app)).into_future());
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut sockets = Vec::new();
        for _ in 0..256 {
            sockets.push(ws_connect(&address, "", None).await.unwrap());
        }
        let WsError::Http(response) = ws_connect(&address, "", None).await.unwrap_err() else {
            panic!("expected WebSocket handshake rejection");
        };
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        sockets.pop().unwrap().close(None).await.unwrap();
        loop {
            match ws_connect(&address, "", None).await {
                Ok(_) => break,
                Err(WsError::Http(response))
                    if response.status() == StatusCode::SERVICE_UNAVAILABLE =>
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                result => panic!("unexpected WebSocket handshake: {result:?}"),
            }
        }
    })
    .await
    .unwrap();
    server.abort();
}

type S3Put = (String, axum::http::HeaderMap, axum::body::Bytes);

async fn mock_s3(
    first_json: Option<(Arc<tokio::sync::Notify>, StatusCode)>,
) -> (
    String,
    tokio::sync::mpsc::UnboundedReceiver<S3Put>,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    use axum::{
        body::Bytes,
        extract::{Path as RoutePath, State},
        http::HeaderMap,
        routing::put,
    };
    let (capture, s3) = tokio::sync::mpsc::unbounded_channel();
    let first_json = Arc::new(std::sync::Mutex::new(first_json));
    let s3_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s3_url = format!("http://{}/bucket", s3_listener.local_addr().unwrap());
    let s3_server = tokio::spawn(
        axum::serve(
            s3_listener,
            Router::new()
                .route(
                    "/bucket/{key}",
                    put(
                        move |State(capture): State<tokio::sync::mpsc::UnboundedSender<_>>,
                              RoutePath(key): RoutePath<String>,
                              headers: HeaderMap,
                              body: Bytes| {
                            let first_json = if key == "highlights.json" {
                                first_json.lock().unwrap().take()
                            } else {
                                None
                            };
                            async move {
                                capture.send((key, headers, body)).unwrap();
                                if let Some((pause, status)) = first_json {
                                    pause.notified().await;
                                    return status;
                                }
                                StatusCode::OK
                            }
                        },
                    ),
                )
                .with_state(capture),
        )
        .into_future(),
    );
    (s3_url, s3, s3_server)
}

async fn recv_s3_pair(s3: &mut tokio::sync::mpsc::UnboundedReceiver<S3Put>) -> (S3Put, S3Put) {
    let first = s3.recv().await.unwrap();
    let second = s3.recv().await.unwrap();
    match (first.0.as_str(), second.0.as_str()) {
        ("highlights.json", "highlights.bin") => (first, second),
        ("highlights.bin", "highlights.json") => (second, first),
        keys => panic!("expected one S3 PUT per snapshot key, got {keys:?}"),
    }
}

#[tokio::test]
async fn highlights_owner_handoff_cancels_pending_s3_retry() {
    let release = Arc::new(tokio::sync::Notify::new());
    let (s3_url, mut s3, server) =
        mock_s3(Some((release.clone(), StatusCode::INTERNAL_SERVER_ERROR))).await;
    let cache = Arc::new(
        HighlightsCache::configured(HighlightsSinkConfig {
            s3_url: Some(s3_url),
            ..HighlightsSinkConfig::default()
        })
        .unwrap(),
    );
    let store = Arc::new(MemoryStore::default());
    let (_, review) = published_review(&store).await;
    let app_a = App::new_static(store, NexusConfig::default())
        .unwrap()
        .with_highlights_cache(cache.clone())
        .unwrap();
    let (confirm, invalidations) = tokio::sync::mpsc::channel(1);
    let app_b = App::new_static(
        Arc::new(FailingStore {
            inner: MemoryStore::default(),
            invalidations: std::sync::Mutex::new(Some(invalidations)),
            failing: false.into(),
            failed: tokio::sync::Notify::new(),
            attempts: 0.into(),
            release_retry: None,
            stall_refresh: None,
        }),
        NexusConfig::default(),
    )
    .unwrap();

    app_a.refresh_highlights().await.unwrap();
    let ((_, _, json), _) = tokio::time::timeout(Duration::from_secs(2), recv_s3_pair(&mut s3))
        .await
        .unwrap();
    let old: HighlightsSnapshot = serde_json::from_slice(&json).unwrap();
    assert_eq!(old.recent[0].id, review);
    release.notify_one();
    // Let the failed response reach the worker, without waiting out its 250 ms backoff.
    tokio::time::sleep(Duration::from_millis(25)).await;
    let app_b = app_b.with_highlights_cache(cache).unwrap();
    let refreshing = tokio::spawn({
        let app_b = app_b.clone();
        async move { app_b.refresh_highlights().await }
    });
    assert!(
        tokio::time::timeout(Duration::from_millis(500), s3.recv())
            .await
            .is_err(),
        "superseded snapshot retried before the replacement listener confirmed"
    );
    confirm.send(HighlightsInvalidation::Refresh).await.unwrap();
    let ((_, _, json), (_, _, bin)) =
        tokio::time::timeout(Duration::from_secs(2), recv_s3_pair(&mut s3))
            .await
            .unwrap();
    let replacement: HighlightsSnapshot = serde_json::from_slice(&json).unwrap();
    assert!(replacement.recent.is_empty());
    assert_eq!(
        HighlightsSnapshot::from_postcard_bytes(&bin).unwrap(),
        replacement
    );
    refreshing.await.unwrap().unwrap();
    server.abort();
}

#[tokio::test]
async fn highlights_owner_handoff_dispatches_empty_when_replacement_projection_fails() {
    let release = Arc::new(tokio::sync::Notify::new());
    let (s3_url, mut s3, server) =
        mock_s3(Some((release.clone(), StatusCode::INTERNAL_SERVER_ERROR))).await;
    let cache = Arc::new(
        HighlightsCache::configured(HighlightsSinkConfig {
            s3_url: Some(s3_url),
            ..HighlightsSinkConfig::default()
        })
        .unwrap(),
    );
    let failing_store = |invalidations| {
        Arc::new(FailingStore {
            inner: MemoryStore::default(),
            invalidations: std::sync::Mutex::new(invalidations),
            failing: true.into(),
            failed: tokio::sync::Notify::new(),
            attempts: 0.into(),
            release_retry: Some(tokio::sync::Notify::new()),
            stall_refresh: None,
        })
    };
    let (oidc, _provider) = mock_oidc().await;
    let (confirm, invalidations) = tokio::sync::mpsc::channel(1);
    let store_b = failing_store(Some(invalidations));
    let app_b = configured_app(
        store_b.clone(),
        &oidc,
        false,
        NexusConfig::default(),
        RateLimit::default(),
    )
    .await;
    let _app_a = router(
        configured_app(
            failing_store(None),
            &oidc,
            false,
            NexusConfig::default(),
            RateLimit::default(),
        )
        .await
        .with_highlights_cache(cache.clone())
        .unwrap(),
    );
    tokio::time::timeout(Duration::from_secs(2), recv_s3_pair(&mut s3))
        .await
        .unwrap();
    release.notify_one();
    // Let the failure reach the worker before handing off during its retry backoff.
    tokio::time::sleep(Duration::from_millis(25)).await;

    let _app_b = router(app_b.with_highlights_cache(cache).unwrap());
    assert!(
        tokio::time::timeout(Duration::from_millis(500), s3.recv())
            .await
            .is_err(),
        "owner A retried before the replacement listener confirmed"
    );
    confirm.send(HighlightsInvalidation::Refresh).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), store_b.failed.notified())
        .await
        .expect("replacement projection did not fail");
    let ((_, _, json), (_, _, bin)) =
        tokio::time::timeout(Duration::from_secs(2), recv_s3_pair(&mut s3))
            .await
            .expect("replacement owner did not publish the withdrawal");
    let empty: HighlightsSnapshot = serde_json::from_slice(&json).unwrap();
    assert!(empty.recent.is_empty());
    assert_eq!(
        HighlightsSnapshot::from_postcard_bytes(&bin).unwrap(),
        empty
    );
    server.abort();
}

#[tokio::test]
async fn dropping_active_app_cancels_pending_s3_retry() {
    let release = Arc::new(tokio::sync::Notify::new());
    let (s3_url, mut s3, server) =
        mock_s3(Some((release.clone(), StatusCode::INTERNAL_SERVER_ERROR))).await;
    let cache = Arc::new(
        HighlightsCache::configured(HighlightsSinkConfig {
            s3_url: Some(s3_url),
            ..HighlightsSinkConfig::default()
        })
        .unwrap(),
    );
    let app_a = App::new_static(Arc::new(MemoryStore::default()), NexusConfig::default())
        .unwrap()
        .with_highlights_cache(cache.clone())
        .unwrap();
    app_a.refresh_highlights().await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), recv_s3_pair(&mut s3))
        .await
        .unwrap();
    release.notify_one();
    // Drop the app during the failed snapshot's backoff, keeping the cache alive.
    tokio::time::sleep(Duration::from_millis(25)).await;
    drop(app_a);
    assert!(
        tokio::time::timeout(Duration::from_millis(500), s3.recv())
            .await
            .is_err(),
        "dropped owner retried a failed S3 snapshot"
    );
    drop(cache);
    server.abort();
}

#[tokio::test]
async fn highlights_owner_handoff_during_initialize_keeps_replacement_sinks_armed() {
    let (s3_url, mut s3, server) = mock_s3(None).await;
    let cache = Arc::new(
        HighlightsCache::configured(HighlightsSinkConfig {
            s3_url: Some(s3_url),
            ..HighlightsSinkConfig::default()
        })
        .unwrap(),
    );
    let (_confirm_a, invalidations_a) = tokio::sync::mpsc::channel(1);
    let app_a = App::new_static(
        Arc::new(FailingStore {
            inner: MemoryStore::default(),
            invalidations: std::sync::Mutex::new(Some(invalidations_a)),
            failing: false.into(),
            failed: tokio::sync::Notify::new(),
            attempts: 0.into(),
            release_retry: None,
            stall_refresh: None,
        }),
        NexusConfig::default(),
    )
    .unwrap()
    .with_highlights_cache(cache.clone())
    .unwrap();
    let mut init_a = Box::pin(app_a.initialize_highlights());
    tokio::select! {
        result = &mut init_a => panic!("unconfirmed initialize_highlights finished early: {result:?}"),
        () = tokio::time::sleep(Duration::from_millis(25)) => {}
    }

    let (oidc, _provider) = mock_oidc().await;
    let app_b = configured_app(
        Arc::new(MemoryStore::default()),
        &oidc,
        false,
        NexusConfig::default(),
        RateLimit::default(),
    )
    .await
    .with_highlights_cache(cache)
    .unwrap();
    let app_b_router = router(app_b);
    let response = app_b_router
        .oneshot(
            Request::builder()
                .uri("/api/public/v1/highlights")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let served: HighlightsSnapshot = serde_json::from_slice(&body).unwrap();
    assert!(served.recent.is_empty());

    let ((_, _, json), (_, _, bin)) =
        tokio::time::timeout(Duration::from_secs(2), recv_s3_pair(&mut s3))
            .await
            .expect("replacement owner did not publish to S3 after handoff during initialize");
    assert_eq!(
        serde_json::from_slice::<HighlightsSnapshot>(&json).unwrap(),
        served
    );
    assert_eq!(
        HighlightsSnapshot::from_postcard_bytes(&bin).unwrap(),
        served
    );
    assert!(init_a.await.is_err());
    server.abort();
}

#[tokio::test]
async fn highlights_owner_handoff_stops_nats_before_second_key() {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::sync::oneshot;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cache = Arc::new(
        HighlightsCache::configured(HighlightsSinkConfig {
            nats_url: Some(format!("nats://{}", listener.local_addr().unwrap())),
            ..HighlightsSinkConfig::default()
        })
        .unwrap(),
    );
    let store_a = Arc::new(MemoryStore::default());
    let (_, review) = published_review(&store_a).await;
    let app_a = App::new_static(store_a, NexusConfig::default())
        .unwrap()
        .with_highlights_cache(cache.clone())
        .unwrap();
    let (confirm, invalidations) = tokio::sync::mpsc::channel(1);
    let app_b = App::new_static(
        Arc::new(FailingStore {
            inner: MemoryStore::default(),
            invalidations: std::sync::Mutex::new(Some(invalidations)),
            failing: false.into(),
            failed: tokio::sync::Notify::new(),
            attempts: 0.into(),
            release_retry: None,
            stall_refresh: None,
        }),
        NexusConfig::default(),
    )
    .unwrap();
    let (held, json_received) = oneshot::channel();
    let (release, ack_released) = oneshot::channel();
    let (closed, owner_a_closed) = oneshot::channel();
    let mock = async {
        let mut handoff = Some((held, ack_released, closed));
        for keys in [
            ["highlights.json"].as_slice(),
            ["highlights.json", "highlights.bin"].as_slice(),
        ] {
            let (socket, _) = listener.accept().await.unwrap();
            let mut wire = BufReader::new(socket);
            wire.write_all(b"INFO {}\r\n").await.unwrap();
            let mut line = String::new();
            wire.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("CONNECT "));
            line.clear();
            wire.read_line(&mut line).await.unwrap();
            let inbox = line.split_ascii_whitespace().nth(1).unwrap().to_owned();
            let mut first_snapshot = None;
            for (subject, key) in
                std::iter::once(("$JS.API.STREAM.INFO.KV_nexus_public".to_owned(), None)).chain(
                    keys.iter()
                        .map(|key| (format!("$KV.nexus_public.{key}"), Some(*key))),
                )
            {
                line.clear();
                wire.read_line(&mut line).await.unwrap();
                let prefix = format!("PUB {subject} {inbox} ");
                let size: usize = line
                    .trim_end()
                    .strip_prefix(&prefix)
                    .unwrap()
                    .parse()
                    .unwrap();
                let mut body = vec![0; size + 2];
                wire.read_exact(&mut body).await.unwrap();
                let reply = match key {
                    None => r#"{"config":{"name":"KV_nexus_public"}}"#,
                    Some(key) => {
                        if key.ends_with(".json") {
                            let snapshot: HighlightsSnapshot =
                                serde_json::from_slice(&body[..size]).unwrap();
                            if handoff.is_some() {
                                assert_eq!(snapshot.recent[0].id, review);
                            } else {
                                assert!(snapshot.recent.is_empty());
                            }
                            first_snapshot = Some(snapshot);
                        } else {
                            assert_eq!(
                                HighlightsSnapshot::from_postcard_bytes(&body[..size]).unwrap(),
                                *first_snapshot.as_ref().unwrap()
                            );
                        }
                        r#"{"stream":"KV_nexus_public","seq":1}"#
                    }
                };
                let closed = if key.is_some()
                    && let Some((held, ack_released, closed)) = handoff.take()
                {
                    held.send(()).unwrap();
                    ack_released.await.unwrap();
                    Some(closed)
                } else {
                    None
                };
                wire.write_all(format!("MSG {inbox} 1 {}\r\n{reply}\r\n", reply.len()).as_bytes())
                    .await
                    .unwrap();
                if let Some(closed) = closed {
                    assert_eq!(
                        wire.read(&mut [0]).await.unwrap(),
                        0,
                        "superseded owner started writing before the replacement confirmed"
                    );
                    closed.send(()).unwrap();
                }
            }
        }
    };
    let handoff = async {
        app_a.refresh_highlights().await.unwrap();
        json_received.await.unwrap();
        let app_b = app_b.with_highlights_cache(cache).unwrap();
        release.send(()).unwrap();
        owner_a_closed.await.unwrap();
        confirm.send(HighlightsInvalidation::Refresh).await.unwrap();
        app_b.refresh_highlights().await.unwrap();
        app_b
    };
    let (_, _app_b) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(mock, handoff)
    })
    .await
    .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn serve_holds_listen_address_during_sink_drain() {
    use rustix::process::{Pid, Signal, kill_process};
    use std::{
        io::BufRead,
        process::{Child, Command, Stdio},
    };
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    struct KillOnDrop(Child);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let (oidc, provider) = mock_oidc().await;
    let release = Arc::new(tokio::sync::Notify::new());
    let (s3_url, mut s3, s3_server) = mock_s3(Some((release.clone(), StatusCode::OK))).await;
    let key = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(key.path(), [b'k'; 32]).unwrap();
    let mut child = KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_nexus-server"))
            .env_clear()
            .env("NO_COLOR", "1")
            .env("NEXUS_DEV_INSECURE_COOKIES", "1")
            .args(["serve", "--memory", "--listen", "127.0.0.1:0", "--issuer"])
            .arg(&oidc.issuer)
            .args(["--public-snapshot-s3-url", &s3_url, "--session-key-file"])
            .arg(key.path())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stdout = child.0.stdout.take().unwrap();
    let addr: std::net::SocketAddr = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::task::spawn_blocking(move || {
            for line in std::io::BufReader::new(stdout).lines() {
                if let Some((_, addr)) = line.unwrap().split_once("Nexus listening address=") {
                    return addr.parse().unwrap();
                }
            }
            panic!("server exited before reporting its listen address");
        }),
    )
    .await
    .unwrap()
    .unwrap();

    tokio::time::timeout(Duration::from_secs(3), async {
        recv_s3_pair(&mut s3).await;
        let mut stream = BufReader::new(TcpStream::connect(addr).await.unwrap());
        stream
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut status = String::new();
        stream.read_line(&mut status).await.unwrap();
        assert!(status.starts_with("HTTP/1.1 200 "), "{status}");
        // Close from the client so server-side TIME_WAIT cannot interfere with the bind check.
        stream.shutdown().await.unwrap();
        stream.read_to_end(&mut Vec::new()).await.unwrap();
    })
    .await
    .unwrap();

    kill_process(
        Pid::from_raw(child.0.id().try_into().unwrap()).unwrap(),
        Signal::TERM,
    )
    .unwrap();
    // Give Axum time to relinquish its listener while the mock still holds the PUT.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        child.0.try_wait().unwrap().is_none(),
        "server exited before the held PUT was released"
    );
    assert_eq!(
        std::net::TcpListener::bind(addr).unwrap_err().kind(),
        std::io::ErrorKind::AddrInUse
    );
    release.notify_one();
    let status = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                break status;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(status.success(), "{status}");
    std::net::TcpListener::bind(addr).unwrap();
    s3_server.abort();
    provider.abort();
}

#[tokio::test]
async fn stalled_nats_does_not_delay_new_s3_snapshots() {
    let (s3_url, mut s3, s3_server) = mock_s3(None).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nats_url = format!("nats://{}", listener.local_addr().unwrap());
    let store = Arc::new(MemoryStore::default());
    let principal = store
        .provision_principal("owner", "test://issuer", "owner")
        .await
        .unwrap();
    let config = NexusConfig {
        tracks: vec![AUDITS.clone()],
        ..NexusConfig::default()
    };
    let cache = Arc::new(
        HighlightsCache::configured(HighlightsSinkConfig {
            nats_url: Some(nats_url),
            s3_url: Some(s3_url),
            ..HighlightsSinkConfig::default()
        })
        .unwrap(),
    );
    let app = App::new_static(store.clone(), config)
        .unwrap()
        .with_highlights_cache(cache.clone())
        .unwrap();
    app.refresh_highlights().await.unwrap();
    let (mut stalled, _) = tokio::time::timeout(Duration::from_millis(1500), listener.accept())
        .await
        .expect("NATS did not connect")
        .unwrap();

    tokio::time::timeout(Duration::from_millis(1500), async {
        let ((_, _, body), _) = recv_s3_pair(&mut s3).await;
        let first: HighlightsSnapshot = serde_json::from_slice(&body).unwrap();
        assert_eq!(first.tracks.phemus.published_count, 0);

        let id = seed_audit(
            &*store,
            Credential::principal(&principal.id),
            &AUDITS,
            audit_fixture(),
            Some(PUBLISHED_AT),
        )
        .await;
        app.refresh_highlights().await.unwrap();
        let ((_, _, json), (_, _, bin)) = recv_s3_pair(&mut s3).await;
        let second: HighlightsSnapshot = serde_json::from_slice(&json).unwrap();
        assert_eq!(second.recent[0].id, id);
        assert_eq!(
            HighlightsSnapshot::from_postcard_bytes(&bin).unwrap(),
            second
        );
    })
    .await
    .expect("S3 did not receive both snapshots while NATS was stalled");

    tokio::time::timeout(
        Duration::from_secs(1),
        cache.drain_sinks(app.highlights_owner(), Duration::from_millis(50)),
    )
    .await
    .expect("a stalled NATS sink exceeded the drain deadline");
    let mut byte = [0];
    use tokio::io::AsyncReadExt;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), stalled.read(&mut byte))
            .await
            .unwrap()
            .unwrap(),
        0,
        "drain must abort the stalled worker"
    );
    s3_server.abort();
}

#[tokio::test]
async fn drains_withdrawal_queued_behind_in_flight_s3_snapshot() {
    let release = Arc::new(tokio::sync::Notify::new());
    let (s3_url, mut s3, server) = mock_s3(Some((release.clone(), StatusCode::OK))).await;
    let store = Arc::new(MemoryStore::default());
    let (owner, review) = published_review(&store).await;
    let app = App::new_static(store.clone(), NexusConfig::default())
        .unwrap()
        .with_highlights_sinks(HighlightsSinkConfig {
            s3_url: Some(s3_url),
            ..HighlightsSinkConfig::default()
        })
        .unwrap();
    app.refresh_highlights().await.unwrap();
    let ((_, _, json), _) = tokio::time::timeout(Duration::from_secs(2), recv_s3_pair(&mut s3))
        .await
        .unwrap();
    let first: HighlightsSnapshot = serde_json::from_slice(&json).unwrap();
    assert_eq!(first.recent[0].id, review);
    store
        .moderate(
            Credential::principal(&owner),
            &REVIEWS,
            &review,
            Action::Unpublish,
            PUBLISHED_AT + 1,
            PublicationApproval::default(),
        )
        .await
        .unwrap();
    app.refresh_highlights().await.unwrap();

    // Poll drain while the original PUT is still held by the mock.
    let drain = app.drain_highlights_sinks();
    tokio::pin!(drain);
    assert!(futures_util::poll!(&mut drain).is_pending());
    release.notify_one();
    tokio::time::timeout(Duration::from_secs(2), drain)
        .await
        .unwrap();
    let ((_, _, json), (_, _, bin)) = recv_s3_pair(&mut s3)
        .now_or_never()
        .expect("drain returned before the withdrawal PUTs");
    let withdrawn: HighlightsSnapshot = serde_json::from_slice(&json).unwrap();
    assert!(withdrawn.recent.is_empty());
    assert_eq!(
        HighlightsSnapshot::from_postcard_bytes(&bin).unwrap(),
        withdrawn
    );
    assert!(s3.try_recv().is_err());
    server.abort();
}

#[tokio::test]
async fn drain_projects_withdrawal_while_watcher_projection_is_in_flight() {
    let inner = MemoryStore::default();
    let (owner, review) = published_review(&inner).await;
    let credential = Credential::principal(&owner);
    let audit = seed_audit(
        &inner,
        credential,
        &AUDITS,
        audit_fixture(),
        Some(PUBLISHED_AT),
    )
    .await;
    let (invalidate, invalidations) = tokio::sync::mpsc::channel(1);
    invalidate
        .send(HighlightsInvalidation::Refresh)
        .await
        .unwrap();
    let (release, stall) = tokio::sync::watch::channel(false);
    let store = Arc::new(FailingStore {
        inner,
        invalidations: std::sync::Mutex::new(Some(invalidations)),
        failing: false.into(),
        failed: tokio::sync::Notify::new(),
        attempts: 0.into(),
        release_retry: None,
        // Both the subscription refresh and explicit startup projection must complete.
        stall_refresh: Some((2, tokio::sync::Notify::new(), stall)),
    });
    let (oidc, _provider) = mock_oidc().await;
    let dir = tempfile::tempdir().unwrap();
    let app = configured_app(
        store.clone(),
        &oidc,
        false,
        NexusConfig::default(),
        RateLimit::default(),
    )
    .await
    .with_highlights_sinks(HighlightsSinkConfig {
        directory: Some(dir.path().into()),
        ..HighlightsSinkConfig::default()
    })
    .unwrap();
    app.initialize_highlights().await.unwrap();
    let (_, warm) = snapshot(&router(app.clone()), JSON, None).await;
    assert!(warm.recent.iter().any(|item| item.id == review));
    assert_file_snapshot(dir.path(), &warm).await;
    assert_eq!(store.attempts.load(Ordering::Relaxed), 2);

    store
        .inner
        .moderate(
            credential,
            &REVIEWS,
            &review,
            Action::Unpublish,
            PUBLISHED_AT + 1,
            PublicationApproval::default(),
        )
        .await
        .unwrap();
    invalidate
        .send(HighlightsInvalidation::Refresh)
        .await
        .unwrap();
    let (_, entered, _) = store.stall_refresh.as_ref().unwrap();
    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .expect("watcher projection did not start");

    tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(app.drain_highlights_sinks(), async {
            entered.notified().await;
            release.send_replace(true);
        });
    })
    .await
    .expect("drain did not replace the stalled watcher projection");
    let json = std::fs::read(dir.path().join("highlights.json")).unwrap();
    let bin = std::fs::read(dir.path().join("highlights.bin")).unwrap();
    let withdrawn: HighlightsSnapshot = serde_json::from_slice(&json).unwrap();
    assert_eq!(withdrawn.tracks.sorrel.published_count, 0);
    assert_eq!(withdrawn.recent.len(), 1);
    assert_eq!(withdrawn.recent[0].id, audit);
    assert_eq!(
        HighlightsSnapshot::from_postcard_bytes(&bin).unwrap(),
        withdrawn
    );
}

#[tokio::test]
async fn startup_nats_cleanup_publishes_binary_after_json_ack_timeout() {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cache = HighlightsCache::configured(HighlightsSinkConfig {
        nats_url: Some(format!("nats://{}", listener.local_addr().unwrap())),
        ..HighlightsSinkConfig::default()
    })
    .unwrap();
    let mock = async {
        for key in ["highlights.json", "highlights.bin"] {
            let (socket, _) = listener.accept().await.unwrap();
            let mut wire = BufReader::new(socket);
            if key.ends_with(".bin") {
                // The old outer deadline left less than a second for this connection.
                tokio::time::sleep(Duration::from_millis(1250)).await;
            }
            wire.write_all(b"INFO {\"headers\":true,\"jetstream\":true}\r\n")
                .await
                .unwrap();
            let mut lines = (&mut wire).lines();
            assert!(
                lines
                    .next_line()
                    .await
                    .unwrap()
                    .unwrap()
                    .starts_with("CONNECT ")
            );
            let sub = lines.next_line().await.unwrap().unwrap();
            let inbox = sub.split_ascii_whitespace().nth(1).unwrap();
            let info = lines.next_line().await.unwrap().unwrap();
            assert_eq!(
                info,
                format!("PUB $JS.API.STREAM.INFO.KV_nexus_public {inbox} 0")
            );
            assert_eq!(lines.next_line().await.unwrap().as_deref(), Some(""));
            let reply = r#"{"config":{"name":"KV_nexus_public"}}"#;
            wire.write_all(format!("MSG {inbox} 1 {}\r\n{reply}\r\n", reply.len()).as_bytes())
                .await
                .unwrap();

            let mut line = String::new();
            wire.read_line(&mut line).await.unwrap();
            let prefix = format!("PUB $KV.nexus_public.{key} {inbox} ");
            let size: usize = line
                .trim_end()
                .strip_prefix(&prefix)
                .unwrap()
                .parse()
                .unwrap();
            let mut body = vec![0; size + 2];
            wire.read_exact(&mut body).await.unwrap();
            if key.ends_with(".json") {
                assert_eq!(wire.read(&mut [0]).await.unwrap(), 0);
            } else {
                let empty = HighlightsSnapshot::from_postcard_bytes(&body[..size]).unwrap();
                assert!(empty.recent.is_empty());
                let ack = r#"{"stream":"KV_nexus_public","seq":1}"#;
                wire.write_all(format!("MSG {inbox} 1 {}\r\n{ack}\r\n", ack.len()).as_bytes())
                    .await
                    .unwrap();
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(12), async {
        tokio::join!(cache.clear_sinks_fail_closed(), mock);
    })
    .await
    .expect("startup cleanup did not finish both NATS key attempts");
}

#[tokio::test]
async fn retries_jetstream_and_publishes_binary_withdrawal_when_json_is_denied() {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    let (s3_url, mut s3, s3_server) = mock_s3(None).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nats_url = format!("nats://u:p%40ss@{}", listener.local_addr().unwrap());
    let (published_tx, mut published_rx) = tokio::sync::mpsc::unbounded_channel();
    let nats_server = tokio::spawn(async move {
        // Fail both attempts in the first dispatch, forcing a worker retry.
        drop(listener.accept().await.unwrap());
        drop(listener.accept().await.unwrap());
        for withdrawal in [false, true] {
            let (socket, _) = listener.accept().await.unwrap();
            let mut wire = BufReader::new(socket);
            wire.write_all(b"INFO {\"headers\":true,\"jetstream\":true}\r\n")
                .await
                .unwrap();
            let mut line = String::new();
            wire.read_line(&mut line).await.unwrap();
            let connect: Value =
                serde_json::from_str(line.strip_prefix("CONNECT ").unwrap()).unwrap();
            assert_eq!(connect["user"], "u");
            assert_eq!(connect["pass"], "p@ss");
            line.clear();
            wire.read_line(&mut line).await.unwrap();
            let sub: Vec<_> = line.split_ascii_whitespace().collect();
            assert_eq!(sub[0], "SUB");
            assert!(sub[1].starts_with("_INBOX."));
            assert_eq!(sub[2], "1");
            let inbox = sub[1].to_owned();
            let mut published = Vec::new();
            for expected in [
                Some("$JS.API.STREAM.INFO.KV_nexus_public"),
                (!withdrawal).then_some("$JS.API.STREAM.CREATE.KV_nexus_public"),
                Some("$KV.nexus_public.highlights.json"),
                Some("$KV.nexus_public.highlights.bin"),
            ]
            .into_iter()
            .flatten()
            {
                line.clear();
                wire.read_line(&mut line).await.unwrap();
                let words: Vec<_> = line.split_ascii_whitespace().collect();
                assert_eq!(&words[..3], ["PUB", expected, &inbox]);
                let size: usize = words[3].parse().unwrap();
                let mut payload = vec![0; size + 2];
                wire.read_exact(&mut payload).await.unwrap();
                assert_eq!(&payload[size..], b"\r\n");
                let reply = if expected.contains("INFO") {
                    assert!(size == 0);
                    wire.write_all(b"PING\r\n").await.unwrap();
                    line.clear();
                    wire.read_line(&mut line).await.unwrap();
                    assert_eq!(line, "PONG\r\n");
                    if withdrawal {
                        json!({"config":{"name":"KV_nexus_public"}})
                    } else {
                        json!({"error":{"code":404}})
                    }
                } else if expected.contains("CREATE") {
                    let config: Value = serde_json::from_slice(&payload[..size]).unwrap();
                    assert_eq!(config["name"], "KV_nexus_public");
                    assert_eq!(config["subjects"], json!(["$KV.nexus_public.>"]));
                    assert_eq!(config["max_msgs_per_subject"], 1);
                    json!({"config":{"name":"KV_nexus_public"}})
                } else if withdrawal && expected.ends_with(".json") {
                    json!({"error":{"code":400,"description":"denied"}})
                } else {
                    published.push(payload[..size].to_vec());
                    json!({"stream":"KV_nexus_public","seq":published.len()})
                }
                .to_string();
                wire.write_all(format!("MSG {inbox} 1 {}\r\n{reply}\r\n", reply.len()).as_bytes())
                    .await
                    .unwrap();
            }
            published_tx.send(published).unwrap();
        }
    });
    let store = Arc::new(MemoryStore::default());
    let (owner, review) = published_review(&store).await;
    let (oidc, _provider) = mock_oidc().await;
    let app = configured_app(
        store.clone(),
        &oidc,
        false,
        NexusConfig::default(),
        RateLimit::default(),
    )
    .await
    .with_highlights_sinks(HighlightsSinkConfig {
        nats_url: Some(nats_url),
        s3_url: Some(s3_url),
        s3_access_key_id: Some("test-id".into()),
        s3_secret_access_key: Some("test-secret".into()),
        ..HighlightsSinkConfig::default()
    })
    .unwrap();
    app.refresh_highlights().await.unwrap();
    let expected = snapshot(&router(app.clone()), JSON, None).await.1;
    let expected = [
        expected.to_json_bytes().unwrap(),
        expected.to_postcard_bytes().unwrap(),
    ];
    let (json, bin) = tokio::time::timeout(Duration::from_secs(5), recv_s3_pair(&mut s3))
        .await
        .unwrap();
    for ((_, headers, body), bytes) in [json, bin].into_iter().zip(&expected) {
        assert_eq!(body.as_ref(), bytes);
        assert_eq!(headers["x-amz-content-sha256"], sha256(bytes));
        let auth = headers[header::AUTHORIZATION].to_str().unwrap();
        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=test-id/"));
        assert!(auth.contains("/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="));
        assert_eq!(auth.split("Signature=").nth(1).unwrap().len(), 64);
    }
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), published_rx.recv())
            .await
            .unwrap()
            .unwrap(),
        expected
    );
    assert!(matches!(
        s3.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
    store
        .moderate(
            Credential::principal(&owner),
            &REVIEWS,
            &review,
            Action::Unpublish,
            PUBLISHED_AT + 1,
            PublicationApproval::default(),
        )
        .await
        .unwrap();
    app.refresh_highlights().await.unwrap();
    let binary = tokio::time::timeout(Duration::from_secs(2), published_rx.recv())
        .await
        .expect("JSON rejection prevented the binary withdrawal")
        .unwrap();
    nats_server.await.unwrap();
    let [binary]: [Vec<u8>; 1] = binary.try_into().unwrap();
    let withdrawn = HighlightsSnapshot::from_postcard_bytes(&binary).unwrap();
    assert!(withdrawn.recent.is_empty());
    assert_eq!(withdrawn.tracks.sorrel.published_count, 0);
    app.drain_highlights_sinks().await;
    s3_server.abort();
}
