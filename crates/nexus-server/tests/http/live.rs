use super::*;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt;
use nexus_core::{
    NexusConfig, TrackKind,
    config::{AcceptedPeer, ShipTarget},
};
use nexus_server::{
    db::WORKLOAD_PRINCIPAL_ISSUER,
    federation::{client as ship_client, ship_once},
    live::Ingest,
    web::{RateLimit, router},
};
use std::time::Duration;
use tokio::net::TcpListener;

const VALUES: &str = "/api/public/v1/values";
const DEVELOPMENTS: &str = "/api/public/v1/developments";
const STREAM: &str = "/api/public/v1/stream";
const INGEST: &str = "/api/v1/federation/ingest";
const ORIGIN: &str = "https://nexus.example";

fn config(origin: &str, tracks: Vec<nexus_core::TrackConfig>) -> NexusConfig {
    let mut config = NexusConfig {
        tracks,
        ..Default::default()
    };
    config.site.public_origin = origin.into();
    config
}

fn value(key: &str, revision: &str, value: i64, public: bool) -> Value {
    json!({
        "key": key, "revision": revision, "value": value, "value_type": "number",
        "as_of": "2023-01-02T03:04:05.123456789Z", "ttl_secs": 60, "is_public": public,
        "label": "Records", "unit": "rows", "source_url": "https://source.example/dataset",
        "provenance": {"method": "query"},
    })
}

fn development(id: &str) -> Value {
    json!({
        "id": id, "kind": "release", "title": "New <release>", "summary": "Public release notes",
        "canonical_url": "https://canonical.example/releases/1", "occurred_at": "2026-07-01T04:05:06Z",
        "tags": ["release", "data"], "payload": {"version": 1},
    })
}

fn expanding_json() -> Value {
    // About 15 KiB on the wire, over 2 MiB after numeric expansion in JSONB.
    let number: Value = serde_json::from_str("1e1000").unwrap();
    Value::Array(vec![number; 2200])
}

async fn token(store: &dyn NexusStore, name: &str, target: &str) -> String {
    let principal = store
        .provision_principal(
            &format!("principal-{name}"),
            WORKLOAD_PRINCIPAL_ISSUER,
            &format!("workload:{name}"),
        )
        .await
        .unwrap();
    let mut bytes = [0; 48];
    getrandom::fill(&mut bytes).unwrap();
    let id = hex::encode(&bytes[..16]);
    let secret = URL_SAFE_NO_PAD.encode(&bytes[16..]);
    store
        .create_token(
            Credential::principal(&principal.id),
            Token {
                id: id.clone(),
                principal_id: principal.id.clone(),
                digest: sha256(secret.as_bytes()),
                scopes: vec!["reviews:write".into()],
                track_scope: Some(vec![target.into()]),
                subject_allowlist: None,
                expires_at: None,
                revoked_at: None,
                last_used_at: None,
                managed_name: None,
                managed_output_path: None,
                managed_cleaned_at: None,
                managed_reader_gid: None,
            },
        )
        .await
        .unwrap();
    format!("nxs_{id}_{secret}")
}

async fn write(
    nexus: &Router,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Value,
) -> axum::response::Response {
    let mut req = request(method, path).header(header::CONTENT_TYPE, "application/json");
    if let Some(token) = token {
        req = req.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    send(nexus, req, body.to_string()).await
}

async fn json_body(response: axum::response::Response) -> Value {
    let status = response.status();
    let content = text(response).await;
    assert_eq!(status, StatusCode::OK, "{content}");
    serde_json::from_str(&content).unwrap()
}

async fn event(body: &mut Body) -> (String, Value) {
    let frame = tokio::time::timeout(Duration::from_secs(5), body.frame())
        .await
        .expect("timed out waiting for live event")
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    let text = std::str::from_utf8(&frame).unwrap();
    let data = text
        .lines()
        .find_map(|line| line.strip_prefix("data: "))
        .unwrap();
    (text.to_owned(), serde_json::from_str(data).unwrap())
}

async fn values_contract(store: Arc<dyn NexusStore>) {
    let (oidc, _) = mock_oidc().await;
    let principal = store
        .provision_principal("live-oidc", &oidc.issuer, "test-person")
        .await
        .unwrap();
    assert_eq!(principal.subject, "test-person");
    let bearer = token(&*store, "writer", "syndb").await;
    let mut disabled = track("disabled", TrackKind::LiveFeed, false);
    disabled.enabled = false;
    let nexus = app_with(
        store.clone(),
        &oidc,
        false,
        config(
            ORIGIN,
            vec![
                track("syndb", TrackKind::LiveFeed, false),
                track("other", TrackKind::LiveFeed, false),
                disabled,
            ],
        ),
        RateLimit::default(),
    )
    .await;
    let put_path = "/api/v1/syndb/values";
    let first = json!({"values": [value("index.rows", "r1", 10, true)], "emit_development": true,
        "development_title": "Index updated", "development_summary": "10 rows"});
    assert_eq!(
        write(&nexus, Method::PUT, put_path, None, first.clone())
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        write(
            &nexus,
            Method::PUT,
            "/api/v1/other/values",
            Some(&bearer),
            first.clone()
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    for key in ["path/key", "UPPER", ""] {
        assert_eq!(
            write(
                &nexus,
                Method::PUT,
                put_path,
                Some(&bearer),
                json!({"values": [value(key, "r1", 0, true)]})
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );
    }
    let mut typo = value("must-not-publish", "r1", 0, false);
    typo.as_object_mut().unwrap().remove("is_public");
    typo["is_publi"] = json!(false);
    assert_eq!(
        write(
            &nexus,
            Method::PUT,
            put_path,
            Some(&bearer),
            json!({"values": [typo]})
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    for (field, invalid) in [
        ("is_publi", json!(false)),
        ("occurred_at", json!("+10000-01-01T00:00:00Z")),
    ] {
        let mut dev = development("must-not-publish");
        dev[field] = invalid;
        assert_eq!(
            write(
                &nexus,
                Method::POST,
                "/api/v1/syndb/developments",
                Some(&bearer),
                dev
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );
    }
    let mut dev = development("oversized-after-expansion");
    dev["payload"] = expanding_json();
    assert_eq!(
        write(
            &nexus,
            Method::POST,
            "/api/v1/syndb/developments",
            Some(&bearer),
            dev
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST,
    );
    let mut future_value = value("index.rows", "r1", 0, true);
    future_value["as_of"] = json!("+10000-01-01T00:00:00Z");
    assert_eq!(
        write(
            &nexus,
            Method::PUT,
            put_path,
            Some(&bearer),
            json!({"values": [future_value]})
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    let receipt =
        json_body(write(&nexus, Method::PUT, put_path, Some(&bearer), first.clone()).await).await;
    assert_eq!(receipt["upserted"], 1);
    let first_seq = receipt["development_seq"].as_i64().unwrap();
    let numeric = json!({"values": [value("other.numeric", "r1", 10, true)]}).to_string();
    for (number, expected) in [("1e3", Some(1)), ("1e3", Some(0)), ("1e1000000", None)] {
        let response = send(
            &nexus,
            request(Method::PUT, put_path)
                .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
                .header(header::CONTENT_TYPE, "application/json"),
            numeric.replace("\"value\":10", &format!("\"value\":{number}")),
        )
        .await;
        if let Some(upserted) = expected {
            assert_eq!(json_body(response).await["upserted"], upserted);
        } else {
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
    }
    let retry = json_body(write(&nexus, Method::PUT, put_path, Some(&bearer), first).await).await;
    assert_eq!(
        retry,
        json!({"upserted": 0, "unchanged": 1, "development_seq": null})
    );

    let jwt = oidc.jwt(|_| {});
    let changed = json!({"values": [value("index.rows", "r2", 12, true), value("index.secret", "r1", 9, false), value("other.rows", "r1", 5, true)]});
    assert_eq!(
        json_body(write(&nexus, Method::PUT, put_path, Some(&jwt), changed).await).await["upserted"],
        3
    );
    let list =
        json_body(get(&nexus, &format!("{VALUES}?track=syndb&prefix=index."), None).await).await;
    assert_eq!(list["schema_version"], 1);
    assert_eq!(list["origin"], ORIGIN);
    assert_eq!(list["values"].as_array().unwrap().len(), 1);
    let current = &list["values"][0];
    assert_eq!(current["value"], 12);
    assert_eq!(current["source_origin"], ORIGIN);
    assert_eq!(current["stale"], true);
    assert_eq!(current["provenance"]["method"], "query");
    assert_eq!(current["ttl_secs"], 60);
    assert_ne!(current["observed_at"], current["as_of"]);
    assert!(current.get("is_public").is_none());
    let page = json_body(
        get(
            &nexus,
            &format!("{VALUES}?track=syndb&prefix=other.&limit=1"),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(page["values"][0]["key"], "other.numeric");
    assert_eq!(page["values"].as_array().unwrap().len(), 1);
    let next = &page["next"];
    let path = format!(
        "{VALUES}?track=syndb&prefix=other.&limit=1&after_track={}&after_key={}",
        next["after_track"].as_str().unwrap(),
        next["after_key"].as_str().unwrap()
    );
    let page = json_body(get(&nexus, &path, None).await).await;
    assert_eq!(page["values"][0]["key"], "other.rows");
    assert_eq!(page["values"].as_array().unwrap().len(), 1);
    assert!(page["next"].is_null());
    let history = json_body(
        get(
            &nexus,
            &format!("{VALUES}/syndb/index.rows?history=10"),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(history["history"].as_array().unwrap().len(), 2);
    assert_eq!(history["history"][0]["revision"], "r2");
    assert_eq!(history["history"][1]["value"], 10);
    assert_eq!(
        get(
            &nexus,
            &format!("{VALUES}/syndb/index.secret?history=10"),
            None
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );

    let pair = |key| json!({"track": "syndb", "key": key});
    let cors_origin = nexus_core::ALLOWED_HIGHLIGHTS_ORIGINS[0];
    let batch_path = format!("{VALUES}/batch");
    let batched = send(
        &nexus,
        request(Method::POST, &batch_path)
            .header(header::ORIGIN, cors_origin)
            .header(header::CONTENT_TYPE, "application/json"),
        json!({"keys": [
            pair("other.rows"), pair("index.secret"), pair("index.rows"),
        ]})
        .to_string(),
    )
    .await;
    assert_eq!(
        batched.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
        cors_origin
    );
    let batched = json_body(batched).await;
    let keys: Vec<_> = batched["values"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value["key"].as_str().unwrap())
        .collect();
    assert_eq!(keys, ["other.rows", "index.rows"]);
    assert_eq!(batched["missing"], json!([pair("index.secret")]));
    for keys in [
        json!([pair("index.rows"), pair("index.rows")]),
        json!([{"track":"bad/track","key":"index.rows"}]),
        json!([pair("a"), pair("b"), pair("c"), pair("d")]),
    ] {
        assert_eq!(
            write(
                &nexus,
                Method::POST,
                &format!("{VALUES}/batch"),
                None,
                json!({"keys":keys})
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );
    }
    for track in ["disabled", "unknown"] {
        let response = send(
            &nexus,
            request(Method::POST, &batch_path)
                .header(header::ORIGIN, cors_origin)
                .header(header::CONTENT_TYPE, "application/json"),
            json!({"keys": [{"track": track, "key": "index.rows"}]}).to_string(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
            cors_origin
        );
    }
    let preflight = send(
        &nexus,
        request(Method::OPTIONS, &batch_path)
            .header(header::ORIGIN, cors_origin)
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
            .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "content-type"),
        Body::empty(),
    )
    .await;
    assert_eq!(preflight.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        preflight.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
        cors_origin
    );
    assert_eq!(
        preflight.headers()[header::ACCESS_CONTROL_ALLOW_METHODS],
        "POST, OPTIONS"
    );
    assert_eq!(
        preflight.headers()[header::ACCESS_CONTROL_ALLOW_HEADERS],
        "Content-Type"
    );
    assert_eq!(
        write(
            &nexus,
            Method::POST,
            &format!("{VALUES}/batch"),
            None,
            json!({"keys": vec![pair("index.rows"); 257]})
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    let response = get(
        &nexus,
        &format!("{STREAM}?tracks=syndb&keys=index.rows"),
        None,
    )
    .await;
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "text/event-stream"
    );
    let mut withdrawn = response.into_body();
    assert!(event(&mut withdrawn).await.0.contains("event: checkpoint"));
    let private = json!({"values": [value("index.rows", "r2", 12, false)]});
    assert_eq!(
        json_body(write(&nexus, Method::PUT, put_path, Some(&bearer), private).await).await["upserted"],
        1
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(5), withdrawn.frame())
            .await
            .expect("withdrawn value did not close the SSE stream")
            .is_none()
    );
    assert_eq!(
        get(&nexus, &format!("{VALUES}/syndb/index.rows"), None)
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    let public = json!({"values": [value("index.rows", "r3", 15, true)]});
    assert_eq!(
        write(&nexus, Method::PUT, put_path, Some(&bearer), public)
            .await
            .status(),
        StatusCode::OK
    );
    let history = json_body(
        get(
            &nexus,
            &format!("{VALUES}/syndb/index.rows?history=10"),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(
        history["history"].as_array().unwrap().len(),
        3,
        "private revision must not enter public history"
    );

    let post = "/api/v1/syndb/developments";
    let created = json_body(
        write(
            &nexus,
            Method::POST,
            post,
            Some(&bearer),
            development("release-1"),
        )
        .await,
    )
    .await;
    assert_eq!(created["created"], true);
    let second_seq = created["seq"].as_i64().unwrap();
    let duplicate = json_body(
        write(
            &nexus,
            Method::POST,
            post,
            Some(&bearer),
            development("release-1"),
        )
        .await,
    )
    .await;
    assert_eq!(duplicate, json!({"seq": second_seq, "created": false}));
    let route = format!("{DEVELOPMENTS}?track=syndb&limit=1");
    let page = get(&nexus, &route, None).await;
    let etag = page.headers()[header::ETAG].clone();
    let first_page = json_body(page).await;
    assert_eq!(first_page["next_seq"], first_seq);
    let next = json_body(get(&nexus, &format!("{route}&since_seq={first_seq}"), None).await).await;
    assert_eq!(next["next_seq"], second_seq);
    assert_eq!(next["developments"][0]["tags"], json!(["release", "data"]));
    let not_modified = send(
        &nexus,
        request(Method::GET, &route)
            .header(header::ORIGIN, cors_origin)
            .header(header::IF_NONE_MATCH, etag),
        Body::empty(),
    )
    .await;
    assert_eq!(not_modified.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(
        not_modified.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
        cors_origin
    );
    assert_eq!(
        not_modified.headers()[header::ACCESS_CONTROL_EXPOSE_HEADERS],
        "ETag"
    );
    for (origin, status) in [
        (cors_origin, StatusCode::NO_CONTENT),
        ("https://not-allowlisted.example", StatusCode::FORBIDDEN),
    ] {
        let response = send(
            &nexus,
            request(Method::OPTIONS, STREAM)
                .header(header::ORIGIN, origin)
                .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
                .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "last-event-id"),
            Body::empty(),
        )
        .await;
        assert_eq!(response.status(), status);
        assert_eq!(
            response
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_HEADERS)
                .map(|value| value.to_str().unwrap()),
            (status == StatusCode::NO_CONTENT).then_some("If-None-Match, Last-Event-ID"),
        );
    }

    for path in [
        VALUES,
        &format!("{VALUES}/syndb/index.rows"),
        DEVELOPMENTS,
        STREAM,
    ] {
        for origin in [cors_origin, "https://not-allowlisted.example"] {
            let response = send(
                &nexus,
                request(Method::GET, path).header(header::ORIGIN, origin),
                Body::empty(),
            )
            .await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response
                    .headers()
                    .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                    .map(|value| value.to_str().unwrap()),
                (origin == cors_origin).then_some(cors_origin),
            );
            assert!(
                response
                    .headers()
                    .get_all(header::VARY)
                    .iter()
                    .any(|value| value == "Origin")
            );
        }
    }

    let sse = send(
        &nexus,
        request(Method::GET, &format!("{STREAM}?tracks=&keys=index.rows"))
            .header(header::ORIGIN, cors_origin)
            .header("Last-Event-ID", first_seq),
        Body::empty(),
    )
    .await;
    assert_eq!(sse.status(), StatusCode::OK);
    assert_eq!(
        sse.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
        cors_origin
    );
    assert_eq!(sse.headers()[header::CONTENT_TYPE], "text/event-stream");
    let (wire, data) = event(&mut sse.into_body()).await;
    assert!(wire.contains("event: development"));
    assert!(wire.contains(&format!("id: {second_seq}")));
    assert_eq!(data["id"], "release-1");

    let mut legacy = development("legacy");
    legacy["occurred_at"] = json!("+10000-01-01T00:00:00Z");
    legacy["title"] = json!("Legacy out-of-range date");
    store
        .live()
        .unwrap()
        .write(
            "syndb",
            Credential::principal(&principal.id),
            vec![],
            vec![nexus_server::live::Development {
                seq: 0,
                track: "syndb".into(),
                source_origin: ORIGIN.into(),
                hop_count: 0,
                data: serde_json::from_value(legacy).unwrap(),
            }],
            false,
        )
        .await
        .unwrap();
    let rss = get(&nexus, "/syndb/rss.xml", None).await;
    assert_eq!(rss.status(), StatusCode::OK);
    let rss = text(rss).await;
    let legacy = rss
        .lines()
        .find(|line| line.contains("Legacy out-of-range date"))
        .unwrap();
    assert!(!legacy.contains("<pubDate>"));
    assert!(rss.contains("<pubDate>"));
    let reverted =
        json!({"values": [value("index.rows", "r1", 10, true)], "emit_development": true});
    let receipt =
        json_body(write(&nexus, Method::PUT, put_path, Some(&bearer), reverted).await).await;
    assert!(receipt["development_seq"].as_i64().unwrap() > first_seq);
    let bounded = json_body(
        get(
            &nexus,
            &format!("{DEVELOPMENTS}?track=syndb&limit=256"),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(bounded["developments"].as_array().unwrap().len(), 3);

    let remote = MemoryStore::default();
    let remote_actor = remote
        .provision_principal(
            "observation-peer",
            WORKLOAD_PRINCIPAL_ISSUER,
            "workload:obs",
        )
        .await
        .unwrap();
    let local_live = store.live().unwrap();
    let remote_live = remote.live().unwrap();
    let tracks = ["syndb".into()];
    let key = nexus_server::live::ValueKey {
        track: "syndb".into(),
        key: "commit-order".into(),
    };
    let mut previous = None;
    for (time, amount) in [(200, 1), (100, 2)] {
        let row = nexus_server::live::LiveValue {
            track: "syndb".into(),
            source_origin: ORIGIN.into(),
            hop_count: 0,
            observed_at: chrono::DateTime::from_timestamp(time, 0).unwrap(),
            data: serde_json::from_value(value("commit-order", "revision", amount, true)).unwrap(),
        };
        local_live
            .write(
                "syndb",
                Credential::principal(&principal.id),
                vec![row],
                vec![],
                false,
            )
            .await
            .unwrap();
        let mut current = local_live
            .values(&tracks, Some(std::slice::from_ref(&key)), None)
            .await
            .unwrap()
            .pop()
            .unwrap();
        assert!(previous.is_none_or(|before| current.observed_at > before));
        previous = Some(current.observed_at);
        current.hop_count = 1;
        remote_live
            .write(
                "syndb",
                Credential::principal(&remote_actor.id),
                vec![current],
                vec![],
                false,
            )
            .await
            .unwrap();
    }
    let received = remote_live
        .values(&tracks, Some(&[key]), None)
        .await
        .unwrap();
    assert_eq!(received[0].data.value, json!(2));
}

#[tokio::test]
async fn withdrawn_public_value_closes_matching_streams() {
    let (oidc, _) = mock_oidc().await;
    let store = Arc::new(MemoryStore::default());
    let bearer = token(&*store, "writer", "syndb").await;
    let nexus = app_with(
        store,
        &oidc,
        false,
        config(ORIGIN, vec![track("syndb", TrackKind::LiveFeed, false)]),
        RateLimit::default(),
    )
    .await;
    let path = "/api/v1/syndb/values";
    assert!(
        write(
            &nexus,
            Method::PUT,
            path,
            Some(&bearer),
            json!({"values": [value("index.rows", "r1", 10, true)]})
        )
        .await
        .status()
        .is_success()
    );
    let mut stream = get(
        &nexus,
        &format!("{STREAM}?tracks=syndb&keys=index.rows"),
        None,
    )
    .await
    .into_body();
    assert!(event(&mut stream).await.0.contains("event: checkpoint"));
    assert!(
        write(
            &nexus,
            Method::PUT,
            path,
            Some(&bearer),
            json!({"values": [value("index.rows", "r1", 10, false)]})
        )
        .await
        .status()
        .is_success()
    );
    let frame = tokio::time::timeout(Duration::from_secs(5), stream.frame())
        .await
        .expect("timed out waiting for the withdrawn value to close the stream");
    assert!(
        frame.is_none(),
        "stream should close instead of keeping a withdrawn value"
    );
}

#[tokio::test]
async fn live_feed_web_method_machine_index_and_rss_use_public_developments() {
    let (oidc, _) = mock_oidc().await;
    let store = Arc::new(MemoryStore::default());
    let bearer = token(&*store, "writer", "syndb").await;
    let nexus = app_with(
        store,
        &oidc,
        false,
        config(ORIGIN, vec![track("syndb", TrackKind::LiveFeed, false)]),
        RateLimit::default(),
    )
    .await;
    let mut private = development("private-release");
    private["is_public"] = json!(false);
    private["title"] = json!("Private release");
    for item in [development("release-1"), private] {
        assert_eq!(
            write(
                &nexus,
                Method::POST,
                "/api/v1/syndb/developments",
                Some(&bearer),
                item
            )
            .await
            .status(),
            StatusCode::OK,
        );
    }
    for path in ["/syndb/method", "/method"] {
        let method = text(get(&nexus, path, None).await).await;
        assert!(method.contains("Live Feed contract"));
        assert!(!method.contains("Audit packages"));
        assert!(!method.contains("Verify a record"));
    }
    let home = text(get(&nexus, "/syndb", None).await).await;
    assert!(home.contains("href=\"/syndb/method\""));
    let index = text(get(&nexus, "/llms.txt", None).await).await;
    for endpoint in [
        "/api/public/v1/values?track=syndb",
        "/api/public/v1/developments?track=syndb",
        "/api/public/v1/stream?tracks=syndb",
    ] {
        assert!(home.contains(&format!("href=\"{endpoint}\"")));
        assert!(index.contains(&format!("({ORIGIN}{endpoint})")));
    }
    assert!(index.contains("## Recent developments"));
    assert!(index.contains(r"[New \<release\>](<https://canonical.example/releases/1>)"));
    assert!(index.contains("Public release notes"));
    assert!(!index.contains("Private release"));
    let rss = text(get(&nexus, "/syndb/rss.xml", None).await).await;
    assert!(rss.contains(&format!(
        "<guid isPermaLink=\"false\">{ORIGIN}/api/public/v1/developments?since_seq=0&amp;limit=1</guid>"
    )));
    assert!(!rss.contains("Private release"));
}

#[tokio::test]
async fn live_value_history_batch_staleness_development_pagination_and_sse_replay() {
    values_contract(Arc::new(MemoryStore::default())).await;
}

#[tokio::test]
async fn live_stream_reconnects_after_value_notification_gap() {
    let (oidc, _) = mock_oidc().await;
    let store = Arc::new(MemoryStore::default());
    let bearer = token(&*store, "writer", "syndb").await;
    let nexus = app_with(
        store,
        &oidc,
        false,
        config(ORIGIN, vec![track("syndb", TrackKind::LiveFeed, false)]),
        RateLimit::default(),
    )
    .await;
    let post = "/api/v1/syndb/developments";
    let put = "/api/v1/syndb/values";
    let route = format!("{STREAM}?tracks=syndb&keys=index.rows");
    let mut body = get(&nexus, &route, None).await.into_body();
    let (checkpoint, _) = event(&mut body).await;
    assert!(checkpoint.contains("event: checkpoint"));
    let resume = checkpoint
        .lines()
        .find_map(|line| line.strip_prefix("id: "))
        .unwrap();
    assert_eq!(resume, "0");
    drop(body);
    let first = json_body(
        write(
            &nexus,
            Method::POST,
            post,
            Some(&bearer),
            development("before"),
        )
        .await,
    )
    .await;
    let mut body = send(
        &nexus,
        request(Method::GET, &route).header("Last-Event-ID", resume),
        Body::empty(),
    )
    .await
    .into_body();
    let (wire, _) = event(&mut body).await;
    let cursor = first["seq"].as_i64().unwrap();
    assert!(wire.contains("event: development"));
    assert!(wire.contains(&format!("id: {cursor}\n")));

    json_body(
        write(
            &nexus,
            Method::POST,
            post,
            Some(&bearer),
            development("during"),
        )
        .await,
    )
    .await;
    json_body(
        write(
            &nexus,
            Method::PUT,
            put,
            Some(&bearer),
            json!({"values": [value("index.rows", "r1", 42, true)]}),
        )
        .await,
    )
    .await;
    // Fill the 1,024-slot buffer without polling the body. The last update
    // to index.rows and the development notification both fall out.
    for batch in 0..4 {
        let values: Vec<_> = (0..256)
            .map(|i| value(&format!("noise.{batch}.{i}"), "r1", i, true))
            .collect();
        json_body(
            write(
                &nexus,
                Method::PUT,
                put,
                Some(&bearer),
                json!({"values": values}),
            )
            .await,
        )
        .await;
    }
    assert!(
        tokio::time::timeout(Duration::from_secs(5), body.frame())
            .await
            .expect("lagged SSE connection did not close")
            .is_none()
    );

    let refreshed = json_body(get(&nexus, &format!("{VALUES}/syndb/index.rows"), None).await).await;
    assert_eq!(refreshed["value"], 42);
    let reconnected = send(
        &nexus,
        request(Method::GET, &route).header("Last-Event-ID", cursor),
        Body::empty(),
    )
    .await;
    let (wire, data) = event(&mut reconnected.into_body()).await;
    assert!(wire.contains("event: development"));
    assert_eq!(data["id"], "during");
}

async fn projection_contract(store: Arc<dyn NexusStore>) {
    let (oidc, _) = mock_oidc().await;
    let mut audit = track("phemus", TrackKind::Audit, false);
    audit.metric_tables.push("moat_metrics.csv".into());
    let long_path = format!("{}abcdefgé/table.csv", "segment/".repeat(31));
    assert!(long_path.len() > 256);
    audit.metric_tables.push(long_path.clone());
    let reviews = [
        track("dandi", TrackKind::Dandi, false),
        track("subjects", TrackKind::SubjectReview, false),
    ];
    let config = config(
        ORIGIN,
        vec![audit.clone(), reviews[0].clone(), reviews[1].clone()],
    );
    let principal = store
        .provision_principal("projector", &oidc.issuer, "projector")
        .await
        .unwrap();
    let actor = Credential::principal(&principal.id);
    let mut audit_ids = Vec::new();
    for (count, time) in [(7, 100), (12, 200)] {
        let mut upload = audit_fixture();
        for name in [long_path.as_str(), "moat_metrics.csv"] {
            let bytes = format!("metric,value\nrules,{count}\n").into_bytes();
            let artifact = json!({"path": name, "kind": "metrics_csv", "sha256": sha256(&bytes), "size_bytes": bytes.len()});
            upload.files.insert(name.into(), bytes);
            upload.doc["files"].as_array_mut().unwrap().push(artifact);
        }
        upload.doc["files"]
            .as_array_mut()
            .unwrap()
            .sort_by(|a, b| a["path"].as_str().cmp(&b["path"].as_str()));
        let id = id(&upload.doc);
        let bundle =
            AuditBundle::validate_for_track(&audit.audit_spec().unwrap(), &id, upload).unwrap();
        store
            .put(actor, &audit, Package::Audit(bundle))
            .await
            .unwrap();
        store
            .moderate(
                actor,
                &audit,
                &id,
                Action::Publish,
                time,
                Default::default(),
            )
            .await
            .unwrap();
        audit_ids.push(id);
    }
    for review in &reviews {
        let upload = review_fixture("000123");
        let id = id(&upload.doc);
        let bundle = ReviewBundle::validate(&id, upload).unwrap();
        store
            .put(actor, review, Package::Review(bundle))
            .await
            .unwrap();
        for action in [Action::Accept, Action::Publish] {
            store
                .moderate(actor, review, &id, action, 250, Default::default())
                .await
                .unwrap();
        }
    }
    let app = configured_app(store.clone(), &oidc, false, config, RateLimit::default()).await;
    app.initialize_live().await.unwrap();
    app.initialize_live().await.unwrap();
    let nexus = router(app);
    let audited_writer = token(&*store, "ordinary-uploader", "phemus").await;
    for (method, path, body) in [
        (
            Method::PUT,
            "/api/v1/phemus/values",
            json!({"values":[value("arbitrary", "r1", 1, true)]}),
        ),
        (
            Method::POST,
            "/api/v1/phemus/developments",
            development("direct-audit-publication"),
        ),
    ] {
        assert_eq!(
            write(&nexus, method, path, Some(&audited_writer), body)
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
    }
    let published = json_body(get(&nexus, &format!("{VALUES}?track=phemus"), None).await).await;
    let long = published["values"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["provenance"]["path"] == long_path)
        .unwrap();
    assert_eq!(
        long["label"],
        &long_path[..long_path.floor_char_boundary(256)]
    );
    let audit_path = format!("{VALUES}/phemus/audit.moat_metrics.csv?history=5");
    let first = json_body(get(&nexus, &audit_path, None).await).await;
    assert_eq!(first["value"]["rows"][0], json!(["rules", "12"]));
    assert_eq!(first["history"].as_array().unwrap().len(), 1);
    let devs = json_body(get(&nexus, &format!("{DEVELOPMENTS}?track=phemus"), None).await).await;
    assert_eq!(devs["developments"].as_array().unwrap().len(), 1);
    assert_eq!(devs["developments"][0]["kind"], "publication_projection");
    for review in &reviews {
        let score =
            json_body(get(&nexus, &format!("/{}/data/impact.json", review.id), None).await).await;
        let impact = json_body(
            get(
                &nexus,
                &format!("{VALUES}/{}/impact.assets_reviewed", review.id),
                None,
            )
            .await,
        )
        .await;
        assert_eq!(impact["value"], score["assets_reviewed"]);
        assert!(impact["value"].as_u64().unwrap() > 0);
    }
    let approval = || PublicationApproval {
        live_origin: Some(ORIGIN),
        ..Default::default()
    };
    let stream = format!("{STREAM}?tracks=phemus&keys=audit.moat_metrics.csv");
    let mut updates = get(&nexus, &stream, None).await.into_body();
    assert!(event(&mut updates).await.0.contains("event: checkpoint"));
    store
        .moderate(
            actor,
            &audit,
            &audit_ids[1],
            Action::Unpublish,
            300,
            approval(),
        )
        .await
        .unwrap();
    let fallback = json_body(get(&nexus, &audit_path, None).await).await;
    assert_eq!(fallback["value"]["rows"][0], json!(["rules", "7"]));
    assert_eq!(
        fallback["history"].as_array().unwrap().len(),
        1,
        "withdrawn value must not appear in history"
    );
    let (wire, value) = event(&mut updates).await;
    assert!(wire.contains("event: value_updated"));
    assert_eq!(value["value"]["rows"][0], json!(["rules", "7"]));
    for (time, withdrawal) in [(301, approval()), (303, PublicationApproval::default())] {
        if time == 303 {
            store
                .moderate(
                    actor,
                    &audit,
                    &audit_ids[0],
                    Action::Publish,
                    302,
                    approval(),
                )
                .await
                .unwrap();
        }
        let response = get(&nexus, &stream, None).await;
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "text/event-stream"
        );
        let mut withdrawn = response.into_body();
        assert!(event(&mut withdrawn).await.0.contains("event: checkpoint"));
        store
            .moderate(
                actor,
                &audit,
                &audit_ids[0],
                Action::Unpublish,
                time,
                withdrawal,
            )
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(5), withdrawn.frame())
                .await
                .expect("removed projection did not close the SSE stream")
                .is_none()
        );
        assert_eq!(
            get(&nexus, &audit_path, None).await.status(),
            StatusCode::NOT_FOUND
        );
    }
}

#[tokio::test]
async fn live_publication_projections_restore_latest_audit_and_use_review_impact() {
    projection_contract(Arc::new(MemoryStore::default())).await;
}

#[tokio::test]
async fn live_shipping_two_servers_remaps_acknowledges_and_fans_out() {
    let (oidc, _) = mock_oidc().await;
    let a_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = format!("http://{}", a_listener.local_addr().unwrap());
    let b = format!("http://{}", b_listener.local_addr().unwrap());
    let source = Arc::new(MemoryStore::default());
    let receiver = Arc::new(MemoryStore::default());
    let writer = token(&*source, "source-writer", "syndb").await;
    let peer = token(&*receiver, "syndb", "beloda").await;
    let wrong = token(&*receiver, "not-syndb", "beloda").await;
    let dir = tempfile::tempdir().unwrap();
    let token_file = dir.path().join("peer-token");
    std::fs::write(&token_file, format!("{peer}\n")).unwrap();
    let target = ShipTarget {
        id: "beloda".into(),
        remote_url: b.clone(),
        token_file: token_file.clone(),
        tracks: vec!["syndb".into(), "signals".into()],
        target_track: Some("beloda".into()),
        target_track_prefix: None,
        include_live_values: true,
        include_developments: true,
        poll_interval_secs: 30,
        max_batch_size: 1,
    };
    let mut sender_config = config(
        &a,
        vec![
            track("syndb", TrackKind::LiveFeed, false),
            track("signals", TrackKind::LiveFeed, false),
        ],
    );
    sender_config.ship_targets.push(target.clone());
    let mut receiver_config = config(&b, vec![track("beloda", TrackKind::LiveFeed, false)]);
    receiver_config.accepted_peers.push(AcceptedPeer {
        id: "syndb".into(),
        origin: a.clone(),
        allowed_tracks: vec!["beloda".into()],
        max_hops: 1,
        allow_private: false,
    });
    let sender = app_with(
        source.clone(),
        &oidc,
        false,
        sender_config,
        RateLimit::default(),
    )
    .await;
    let recv = app_with(
        receiver.clone(),
        &oidc,
        false,
        receiver_config,
        RateLimit::default(),
    )
    .await;
    assert_eq!(
        send(&recv, request(Method::POST, INGEST), "not json")
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    for (method, path, body) in [
        (
            Method::PUT,
            "/api/v1/beloda/values",
            json!({"values": [value("local", "r1", 1, true)]}),
        ),
        (
            Method::POST,
            "/api/v1/beloda/developments",
            development("local-spoof"),
        ),
    ] {
        assert_eq!(
            write(&recv, method, path, Some(&peer), body).await.status(),
            StatusCode::FORBIDDEN
        );
    }
    let recv_router = recv.clone();
    let a_task = tokio::spawn(async move { axum::serve(a_listener, sender).await.unwrap() });
    let b_task = tokio::spawn(async move { axum::serve(b_listener, recv_router).await.unwrap() });
    let client = ship_client().unwrap();
    let mut stream_a = get(
        &recv,
        &format!("{STREAM}?tracks=beloda&keys=syndb.index.rows"),
        None,
    )
    .await
    .into_body();
    let mut stream_b = get(
        &recv,
        &format!("{STREAM}?tracks=beloda&keys=syndb.index.rows"),
        None,
    )
    .await
    .into_body();
    for stream in [&mut stream_a, &mut stream_b] {
        assert!(event(stream).await.0.contains("event: checkpoint"));
    }

    assert!(client.put(format!("{a}/api/v1/syndb/values")).bearer_auth(&writer)
        .json(&json!({"values": [value("index.rows", "r1", 42, true), value("secret", "r1", 99, false)]}))
        .send().await.unwrap().status().is_success());
    // This key is valid locally but exceeds 128 characters with the syndb prefix.
    let overlong = "k".repeat(123);
    assert!(
        client
            .put(format!("{a}/api/v1/syndb/values"))
            .bearer_auth(&writer)
            .json(&json!({"values": [value(&overlong, "r1", 99, true)]}))
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );
    let writer_signals = token(&*source, "signals-writer", "signals").await;
    assert!(
        client
            .put(format!("{a}/api/v1/signals/values"))
            .bearer_auth(&writer_signals)
            .json(&json!({"values": [value("index.rows", "s1", 5, true)]}))
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );
    assert!(
        client
            .post(format!("{a}/api/v1/syndb/developments"))
            .bearer_auth(&writer)
            .json(&development("shipped-1"))
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );
    let live = source.live().unwrap();
    ship_once(live, &client, &a, &target, false).await.unwrap();
    let state = live.ship_state("beloda").await.unwrap();
    assert_eq!(state.last_acked_seq, 1);
    assert!(state.last_values_digest.is_some());
    assert!(state.last_shipped_at.is_some());
    for stream in [&mut stream_a, &mut stream_b] {
        let (wire, data) = event(stream).await;
        assert!(wire.contains("event: value_updated"));
        assert_eq!(data["track"], "beloda");
        assert_eq!(data["key"], "syndb.index.rows");
        assert_eq!(data["source_origin"], a);
        let (wire, data) = event(stream).await;
        assert!(wire.contains("event: development"));
        assert_eq!(data["id"], "shipped-1");
        assert_eq!(data["hop_count"], 1);
        assert_eq!(data["source_origin"], a);
    }
    let published = json_body(get(&recv, &format!("{VALUES}?track=beloda"), None).await).await;
    assert_eq!(published["values"].as_array().unwrap().len(), 2);
    assert_eq!(published["values"][0]["key"], "signals.index.rows");
    assert!(!published.to_string().contains("secret"));
    let html = text(get(&recv, "/beloda", None).await).await;
    assert!(
        html.contains(&a) && html.contains("syndb.index.rows") && !html.contains("New <release>")
    );
    let atom = text(get(&recv, "/feed.xml", None).await).await;
    assert!(atom.contains(&format!("<name>{a}</name>")) && atom.contains("New &lt;release&gt;"));
    ship_once(live, &client, &a, &target, false).await.unwrap();
    assert_eq!(
        live.ship_state("beloda").await.unwrap().last_shipped_at,
        state.last_shipped_at
    );

    // Refreshing `as_of` on an unchanged value updates freshness locally and on the peer
    // without adding a duplicate history entry or emitting a new development.
    let refreshed_as_of = chrono::DateTime::from_timestamp_micros(
        (chrono::Utc::now() + chrono::TimeDelta::seconds(30)).timestamp_micros(),
    )
    .unwrap();
    let mut refreshed = value("index.rows", "r1", 42, true);
    refreshed["as_of"] = json!(refreshed_as_of);
    let refresh_resp: Value = client
        .put(format!("{a}/api/v1/syndb/values"))
        .bearer_auth(&writer)
        .json(&json!({
            "values": [refreshed],
            "emit_development": true,
            "development_title": "Should not emit",
            "development_summary": "Unchanged value refresh"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(refresh_resp["upserted"], 0);
    assert_eq!(refresh_resp["unchanged"], 1);
    assert!(refresh_resp["development_seq"].is_null());
    ship_once(live, &client, &a, &target, false).await.unwrap();
    let (wire, data) = event(&mut stream_a).await;
    assert!(wire.contains("event: value_updated"));
    assert_eq!(data["track"], "beloda");
    assert_eq!(data["key"], "syndb.index.rows");
    assert_eq!(
        data["as_of"].as_str().unwrap(),
        refreshed_as_of.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
    );
    let refreshed_remote = json_body(
        get(
            &recv,
            &format!("{VALUES}/beloda/syndb.index.rows?history=5"),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(
        refreshed_remote["as_of"].as_str().unwrap(),
        refreshed_as_of.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
    );
    assert_eq!(refreshed_remote["history"].as_array().unwrap().len(), 1);
    let devs_after_refresh =
        json_body(get(&recv, &format!("{DEVELOPMENTS}?track=beloda"), None).await).await;
    assert_eq!(
        devs_after_refresh["developments"].as_array().unwrap().len(),
        1
    );

    let records = receiver.live().unwrap();
    let beloda = ["beloda".into()];
    let mut replay = Ingest {
        source_origin: a.clone(),
        target_track: "beloda".into(),
        values: records.values(&beloda, None, None).await.unwrap(),
        developments: records.developments(&beloda, Some(0), 5).await.unwrap(),
    };
    for collection in ["values", "developments"] {
        let mut missing = json!(replay);
        missing[collection][0]
            .as_object_mut()
            .unwrap()
            .remove("is_public");
        assert_eq!(
            write(&recv, Method::POST, INGEST, Some(&peer), missing)
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        let mut unknown = json!(replay);
        unknown[collection][0]["is_publi"] = json!(false);
        assert_eq!(
            write(&recv, Method::POST, INGEST, Some(&peer), unknown)
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
    let retry =
        json_body(write(&recv, Method::POST, INGEST, Some(&peer), json!(replay)).await).await;
    assert_eq!(
        retry,
        json!({"accepted_values": 0, "unchanged_values": 2, "accepted_developments": 0,
        "duplicate_developments": 1, "highest_remote_seq": 1})
    );
    assert_eq!(
        write(&recv, Method::POST, INGEST, None, json!(replay))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        write(&recv, Method::POST, INGEST, Some(&wrong), json!(replay))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    replay.source_origin = "https://unlisted.example".into();
    assert_eq!(
        write(&recv, Method::POST, INGEST, Some(&peer), json!(replay))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    replay.source_origin.clone_from(&a);
    replay.values[0].data.is_public = false;
    assert_eq!(
        write(&recv, Method::POST, INGEST, Some(&peer), json!(replay))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    replay.values[0].data.is_public = true;
    replay.developments[0].hop_count = 2;
    assert_eq!(
        write(&recv, Method::POST, INGEST, Some(&peer), json!(replay))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    replay.developments[0].hop_count = 1;
    replay.developments[0].source_origin.clone_from(&b);
    assert_eq!(
        write(&recv, Method::POST, INGEST, Some(&peer), json!(replay))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );

    let mut newest = replay.values.remove(0);
    let mut delayed = newest.clone();
    delayed.observed_at += chrono::TimeDelta::seconds(1);
    delayed.data.value = json!(-1);
    newest.observed_at += chrono::TimeDelta::seconds(2);
    replay.values = vec![newest.clone()];
    replay.developments.clear();
    let history_path = format!("{VALUES}/beloda/{}?history=10", newest.data.key);
    let before = json_body(get(&recv, &history_path, None).await).await;
    let receipt =
        json_body(write(&recv, Method::POST, INGEST, Some(&peer), json!(replay)).await).await;
    assert_eq!(receipt["unchanged_values"], 1);
    replay.values = vec![delayed];
    let receipt =
        json_body(write(&recv, Method::POST, INGEST, Some(&peer), json!(replay)).await).await;
    assert_eq!(receipt["unchanged_values"], 1);
    let after = json_body(get(&recv, &history_path, None).await).await;
    assert_eq!(after["observed_at"], json!(newest.observed_at));
    assert_eq!(after["value"], before["value"]);
    assert_eq!(after["history"], before["history"]);
    let failing = ShipTarget {
        id: "failure-test".into(),
        ..target
    };
    std::fs::write(&token_file, &wrong).unwrap();
    assert!(ship_once(live, &client, &a, &failing, false).await.is_err());
    let failure = live.ship_state(&failing.id).await.unwrap();
    assert_eq!(failure.consecutive_failures, 1);
    assert_eq!(failure.last_acked_seq, 0);
    assert!(failure.next_attempt_at.unwrap() > chrono::Utc::now());
    assert!(failure.last_error.unwrap().contains("403"));
    ship_once(live, &client, &a, &failing, false).await.unwrap();
    assert_eq!(
        live.ship_state(&failing.id)
            .await
            .unwrap()
            .consecutive_failures,
        1
    );
    std::fs::write(&token_file, &peer).unwrap();
    let principal = source
        .provision_principal(
            "legacy-fixture",
            WORKLOAD_PRINCIPAL_ISSUER,
            "workload:legacy-fixture",
        )
        .await
        .unwrap();
    let mut legacy = development("legacy-date");
    legacy["occurred_at"] = json!("+10000-01-01T00:00:00Z");
    let large = |id| {
        let mut dev = development(id);
        let number: Value = serde_json::from_str("1e1000").unwrap();
        dev["payload"] = json!({"numbers": vec![number; 100], "text": "x".repeat(970_000)});
        dev
    };
    let item = |data| nexus_server::live::Development {
        seq: 0,
        track: "syndb".into(),
        source_origin: a.clone(),
        hop_count: 0,
        data: serde_json::from_value(data).unwrap(),
    };
    let seeded = live
        .write(
            "syndb",
            Credential::principal(&principal.id),
            vec![],
            vec![
                item(development("before-gap")),
                item(legacy),
                item(large("after-gap")),
                item(large("next-large")),
            ],
            false,
        )
        .await
        .unwrap();
    // Let adjacent large records share a batch unless the normalized budget splits them.
    let failing = ShipTarget {
        max_batch_size: 10,
        ..failing
    };
    ship_once(live, &client, &a, &failing, true).await.unwrap();
    assert_eq!(
        live.ship_state(&failing.id)
            .await
            .unwrap()
            .consecutive_failures,
        0
    );
    assert_eq!(
        live.ship_state(&failing.id).await.unwrap().last_acked_seq,
        seeded.developments[3].0
    );
    let rows = records.developments(&beloda, Some(0), 10).await.unwrap();
    assert_eq!(
        rows.iter().map(|d| d.data.id.as_str()).collect::<Vec<_>>(),
        ["shipped-1", "before-gap", "after-gap", "next-large"]
    );
    let local_writer = token(&*receiver, "local-beloda", "beloda").await;
    assert_eq!(
        write(
            &recv,
            Method::PUT,
            "/api/v1/beloda/values",
            Some(&local_writer),
            json!({"values":[value("syndb.conflict", "local", 1, true)]})
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert!(
        client
            .put(format!("{a}/api/v1/syndb/values"))
            .bearer_auth(&writer)
            .json(&json!({"values":[value("conflict", "remote", 2, true)]}))
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );
    let mut dev = development("delivered-after-conflict");
    dev["is_public"] = json!(true);
    let last = client
        .post(format!("{a}/api/v1/syndb/developments"))
        .bearer_auth(&writer)
        .json(&dev)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["seq"]
        .as_i64()
        .unwrap();
    assert!(ship_once(live, &client, &a, &failing, true).await.is_err());
    let state = live.ship_state(&failing.id).await.unwrap();
    assert_eq!(state.last_acked_seq, last);
    assert!(state.last_error.unwrap().contains("409"));
    let delivered = records.developments(&beloda, Some(0), 10).await.unwrap();
    assert_eq!(
        delivered.last().unwrap().data.id,
        "delivered-after-conflict"
    );
    a_task.abort();
    b_task.abort();
}

#[tokio::test]
#[ignore = "requires a fresh disposable PostgreSQL database in NEXUS_TEST_DATABASE_URL"]
async fn postgres_live_values_projection_and_pg_notify() {
    let url = std::env::var("NEXUS_TEST_DATABASE_URL").unwrap();
    let store = Arc::new(PgStore::connect(&url).await.unwrap());
    store.migrate().await.unwrap();
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    for (table, column) in [
        ("ship_state", "routing_fingerprint"),
        ("developments", "payload_within_budget"),
    ] {
        sqlx::query(&format!(
            "ALTER TABLE {table} RENAME COLUMN {column} TO pending_migration"
        ))
        .execute(&pool)
        .await
        .unwrap();
        assert!(store.ready().await.is_err());
        sqlx::query(&format!(
            "ALTER TABLE {table} RENAME COLUMN pending_migration TO {column}"
        ))
        .execute(&pool)
        .await
        .unwrap();
        store.ready().await.unwrap();
    }
    let peer = PgStore::connect(&url).await.unwrap();
    let mut events = peer.live().unwrap().subscribe().await.unwrap();
    values_contract(store.clone()).await;
    assert!(
        matches!(tokio::time::timeout(Duration::from_secs(5), events.recv()).await.unwrap().unwrap(),
        nexus_server::live::LiveEvent::Value { track, key } if track == "syndb" && key == "index.rows")
    );
    projection_contract(store.clone()).await;
    let live = store.live().unwrap();
    let mut state = live.ship_state("peer").await.unwrap();
    let mut stale = state.clone();
    state.last_acked_seq = 7;
    live.save_ship_state(state).await.unwrap();
    stale.last_acked_seq = 8;
    live.save_ship_state(stale).await.unwrap();
    assert_eq!(live.ship_state("peer").await.unwrap().last_acked_seq, 7);
    let (a, b) = tokio::join!(
        live.claim_ship_route("peer", "route-a"),
        peer.live().unwrap().claim_ship_route("peer", "route-b"),
    );
    let a = a.unwrap();
    assert_ne!(a, b.unwrap());
    let mut reset = live.ship_state("peer").await.unwrap();
    assert_eq!(reset.last_acked_seq, 0);
    reset.last_acked_seq = 5;
    live.save_ship_state(reset).await.unwrap();
    assert!(
        live.claim_ship_route("peer", if a { "route-a" } else { "route-b" })
            .await
            .unwrap()
    );
    assert_eq!(live.ship_state("peer").await.unwrap().last_acked_seq, 5);

    let tracks = ["syndb".to_owned()];
    let baseline = live.developments(&tracks, None, 1).await.unwrap()[0].seq;
    let new_value = |revision, payload| {
        let mut data = value("legacy-large", revision, 0, true);
        data["value"] = payload;
        nexus_server::live::LiveValue {
            track: "syndb".into(),
            source_origin: ORIGIN.into(),
            hop_count: 0,
            observed_at: chrono::Utc::now(),
            data: serde_json::from_value(data).unwrap(),
        }
    };
    let dev = |id, payload| {
        let mut data = development(id);
        data["payload"] = payload;
        nexus_server::live::Development {
            seq: 0,
            track: "syndb".into(),
            source_origin: ORIGIN.into(),
            hop_count: 0,
            data: serde_json::from_value(data).unwrap(),
        }
    };
    let actor = Credential::principal("live-oidc");
    live.write(
        "syndb",
        actor,
        vec![new_value("r1", expanding_json())],
        vec![
            dev("legacy-large", expanding_json()),
            dev("later", json!({})),
        ],
        false,
    )
    .await
    .unwrap();
    let key = nexus_server::live::ValueKey {
        track: "syndb".into(),
        key: "legacy-large".into(),
    };
    assert!(
        live.values(&tracks, Some(std::slice::from_ref(&key)), None)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        live.values_page(&tracks, Some("legacy-large"), None, 1)
            .await
            .unwrap()
            .is_empty()
    );
    let visible = live.developments(&tracks, Some(baseline), 5).await.unwrap();
    assert_eq!(
        visible
            .iter()
            .map(|d| d.data.id.as_str())
            .collect::<Vec<_>>(),
        ["later"]
    );
    live.write(
        "syndb",
        actor,
        vec![new_value("r2", json!(1))],
        vec![],
        false,
    )
    .await
    .unwrap();
    let history = live.history(&key, 10).await.unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].revision, "r2");

    let mut resets = peer.live().unwrap().subscribe().await.unwrap();
    let disconnected: Vec<bool> = sqlx::query_scalar(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity
         WHERE pid <> pg_backend_pid() AND query LIKE 'LISTEN %nexus_live_events%'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(!disconnected.is_empty() && disconnected.into_iter().all(|ok| ok));
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut count = 0;
        while count < 2 {
            if matches!(
                resets.recv().await.unwrap(),
                nexus_server::live::LiveEvent::Reset
            ) {
                count += 1;
            }
        }
    })
    .await
    .expect("listener must reset streams on disconnect and on reconnect");
}
