#[path = "../../nexus-server/tests/common/mod.rs"]
#[allow(
    dead_code,
    reason = "shared with the server's larger integration suite"
)]
mod fixtures;

use axum::{
    Router,
    http::{HeaderMap, StatusCode},
    routing::{get, put},
};
use nexus_core::{NexusConfig, TrackKind, canonical_json_bytes, feedback::FeedbackRecord};
use nexus_server::db::{Credential, MemoryStore, NexusStore};
use serde_json::json;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::Command,
    sync::{Arc, atomic::Ordering},
};

async fn run(args: Vec<String>) -> std::process::Output {
    run_bin(env!("CARGO_BIN_EXE_nexus-upload"), args).await
}

async fn run_bin(bin: &'static str, args: Vec<String>) -> std::process::Output {
    tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .env("NEXUS_DEV_ALLOW_HTTP", "1")
            .env_remove("NEXUS_TOKEN")
            .env_remove("NEXUS_CONFIG")
            .env_remove("NEXUS_PUBLIC_URL")
            .env_remove("NEXUS_OIDC_ISSUER")
            .env_remove("NEXUS_UPLOAD_CLIENT_ID")
            .env_remove("NEXUS_UPLOAD_SCOPE")
            .args(args)
            .output()
            .unwrap()
    })
    .await
    .unwrap()
}

fn write_bundle(dir: &Path, manifest: &str, bundle: nexus_core::Upload) {
    fs::create_dir_all(dir).unwrap();
    fs::write(
        dir.join(manifest),
        canonical_json_bytes(&bundle.doc).unwrap(),
    )
    .unwrap();
    for (path, bytes) in bundle.files {
        let path = dir.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }
}

#[tokio::test]
async fn explicit_token_file_accepts_private_raw_and_json_credentials() {
    let router = Router::new().route(
        "/api/v1/whoami",
        get(|headers: HeaderMap| async move {
            if headers["authorization"] == "Bearer nxs_workload_fixture" {
                (StatusCode::OK, r#"{"principal":"workload"}"#)
            } else {
                (StatusCode::UNAUTHORIZED, "")
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let root = tempfile::tempdir().unwrap();
    let token = root.path().join("token");
    let args = vec![
        "whoami".into(),
        "--remote".into(),
        origin,
        "--token-file".into(),
        token.to_str().unwrap().into(),
    ];
    fs::write(&token, "nxs_workload_fixture\r\n").unwrap();
    for mode in [0o400, 0o440, 0o600, 0o640, 0o444, 0o660] {
        fs::set_permissions(&token, fs::Permissions::from_mode(mode)).unwrap();
        let output = run(args.clone()).await;
        if matches!(mode, 0o444 | 0o660) {
            assert!(!output.status.success());
            assert!(String::from_utf8_lossy(&output.stderr).contains("explicit token file"));
        } else {
            assert!(
                output.status.success(),
                "mode {mode:o}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("workload"));
        }
    }
    fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(
        &token,
        " \r\n{\"access_token\":\"nxs_workload_fixture\",\"expires_at\":null}\n",
    )
    .unwrap();
    assert!(run(args).await.status.success());
    server.abort();
}

#[tokio::test]
async fn remote_errors_include_only_a_bounded_single_line_of_body() {
    let failure = || async {
        (
            StatusCode::CONFLICT,
            format!(
                " \r\npolicy\t rejected\x1b  upload {}\nHIDDEN",
                "x".repeat(4096)
            ),
        )
    };
    let router = Router::new()
        .route("/api/v1/whoami", get(failure))
        .route("/api/v1/reviews/reviews/{id}", put(failure));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let root = tempfile::tempdir().unwrap();
    let token = root.path().join("token");
    fs::write(&token, "nxs_workload_fixture").unwrap();
    fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).unwrap();
    let bundle = root.path().join("bundle");
    write_bundle(&bundle, "review.json", fixtures::review_fixture("000123"));
    for mut args in [
        vec!["whoami".into()],
        vec!["upload-review".into(), bundle.to_str().unwrap().into()],
    ] {
        args.extend([
            "--remote".into(),
            origin.clone(),
            "--token-file".into(),
            token.to_str().unwrap().into(),
        ]);
        let output = run(args).await;
        assert!(!output.status.success());
        let stderr = String::from_utf8(output.stderr).unwrap();
        let (_, detail) = stderr
            .split_once("409 Conflict: ")
            .unwrap_or_else(|| panic!("{stderr}"));
        let detail = detail.trim_end();
        assert!(detail.starts_with("policy rejected upload "));
        assert!(!detail.contains(char::is_control));
        assert!(!detail.contains("HIDDEN"));
        assert!(detail.len() <= 4096);
    }
    server.abort();
}

#[tokio::test]
async fn device_login_and_cli_upload_to_server() {
    let (oidc, provider) = fixtures::mock_oidc().await;
    let store = Arc::new(MemoryStore::default());
    store
        .provision_principal("cli-test", &oidc.issuer, "test-person")
        .await
        .unwrap();
    let reviews = fixtures::track("dataset-review", TrackKind::Dandi, true);
    let audits = fixtures::track("quality-audit", TrackKind::Audit, false);
    let config = NexusConfig {
        tracks: vec![
            fixtures::track("signals", TrackKind::LiveFeed, false),
            reviews.clone(),
            audits.clone(),
        ],
        ..NexusConfig::default()
    };
    let router = fixtures::app_with(store.clone(), &oidc, false, config, Default::default()).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    // Keep fixtures in Cargo's per-target scratch directory, not HOME.
    let tmp_parent = env!("CARGO_TARGET_TMPDIR");
    fs::create_dir_all(tmp_parent).unwrap();
    let root = tempfile::tempdir_in(tmp_parent).unwrap();
    let token = root.path().join("token.json");
    let token_arg = token.to_str().unwrap().to_owned();
    let config = write_config(root.path(), &origin, Some(&oidc.issuer));
    let output = run(vec![
        "login".into(),
        "--config".into(),
        config.clone(),
        "--token-file".into(),
        token_arg.clone(),
    ])
    .await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let log = String::from_utf8(output.stderr).unwrap();
    assert!(log.contains("ABCD-1234"));
    assert!(!log.contains("mock-device-secret"));
    assert_eq!(oidc.device_polls.load(Ordering::Relaxed), 1);
    assert_eq!(
        fs::metadata(&token).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let saved: serde_json::Value = serde_json::from_slice(&fs::read(&token).unwrap()).unwrap();
    assert!(!log.contains(saved["access_token"].as_str().unwrap()));
    let remote = |mut args: Vec<String>| {
        args.extend([
            "--config".into(),
            config.clone(),
            "--token-file".into(),
            token_arg.clone(),
        ]);
        args
    };
    let who = run(remote(vec!["whoami".into()])).await;
    assert!(
        who.status.success(),
        "{}",
        String::from_utf8_lossy(&who.stderr)
    );
    assert!(String::from_utf8(who.stdout).unwrap().contains("cli-test"));

    let review = fixtures::review_fixture("000123");
    let review_id = fixtures::id(&review.doc);
    let store_dir = root.path().join("review-store");
    write_bundle(
        &store_dir.join("reviews/000123").join(&review_id),
        "review.json",
        review,
    );
    let mut successor = fixtures::review_fixture("000123");
    successor.doc["supersedes"] = json!(review_id);
    let successor_id = fixtures::id(&successor.doc);
    write_bundle(
        &store_dir.join("reviews/00-successor"),
        "review.json",
        successor,
    );
    fs::create_dir_all(store_dir.join("dandisets")).unwrap();
    fs::write(
        store_dir.join("dandisets/000123.json"),
        canonical_json_bytes(&fixtures::metadata(serde_json::json!({"source":"cli"}))).unwrap(),
    )
    .unwrap();
    fs::write(
        store_dir.join("dandisets/000006.json"),
        fixtures::SPARSE_000006,
    )
    .unwrap();
    let feedback_dir = store_dir.join("feedback");
    fs::create_dir(&feedback_dir).unwrap();
    let draft = |id, dandiset| {
        json!({
            "schema_version":"1", "feedback_id":id, "dandiset_id":dandiset, "review_ids":[review_id],
            "quoted_finding_ids":[], "channel":"email", "status":"drafted",
            "events":[{"at":"2026-01-01T00:00:00Z","actor":"reviewer","status":"drafted"}]
        })
    };
    let mut existing = draft("conflict", "000999");
    existing["review_ids"] = json!([fixtures::id(&fixtures::review_fixture("000999").doc)]);
    let (record, timers) = FeedbackRecord::validate(&existing, nexus_core::now()).unwrap();
    store
        .put_feedback(
            Credential::principal("cli-test"),
            &reviews,
            record,
            timers,
            existing,
        )
        .await
        .unwrap();
    let first = draft("first-draft", "000123");
    let second = draft("second-draft", "000123");
    fs::write(feedback_dir.join("01.json"), first.to_string()).unwrap();
    fs::write(feedback_dir.join("02.json"), second.to_string()).unwrap();
    fs::write(
        feedback_dir.join("03.json"),
        draft("conflict", "000123").to_string(),
    )
    .unwrap();
    let args = remote(vec![
        "upload-review".into(),
        store_dir.to_str().unwrap().into(),
    ]);
    let refused = run(args.clone()).await;
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr)
            .contains("/api/v1/dataset-review/feedback/conflict")
    );
    assert_eq!(
        String::from_utf8(refused.stdout).unwrap(),
        "201 Created /api/v1/dataset-review/feedback/first-draft\n\
         201 Created /api/v1/dataset-review/feedback/second-draft\n"
    );
    assert!(
        store
            .entry(&reviews, &review_id, false)
            .await
            .unwrap()
            .is_none()
    );
    fs::remove_file(feedback_dir.join("03.json")).unwrap();
    for expect in ["201 Created", "200 OK"] {
        let result = run(args.clone()).await;
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let log = String::from_utf8(result.stdout).unwrap();
        for id in ["000006", "000123"] {
            assert!(log.contains(&format!("{expect} /api/v1/dataset-review/dandisets/{id}")));
        }
        let review = log
            .find(&format!(
                "{expect} /api/v1/dataset-review/reviews/{review_id}"
            ))
            .unwrap();
        let superseding = log
            .find(&format!(
                "{expect} /api/v1/dataset-review/reviews/{successor_id}"
            ))
            .unwrap();
        assert!(review < superseding);
        assert!(
            log.find("200 OK /api/v1/dataset-review/feedback/first-draft")
                .unwrap()
                < review
        );
        assert!(
            log.find("200 OK /api/v1/dataset-review/feedback/second-draft")
                .unwrap()
                < review
        );
    }
    assert_eq!(
        store
            .feedback(&reviews, Some("000123"), false)
            .await
            .unwrap(),
        [first, second]
    );
    assert_eq!(
        store
            .metadata(&reviews, "000006", false)
            .await
            .unwrap()
            .unwrap()["assets_summary"]["encodings"],
        json!({"hdf5": 53})
    );
    fs::write(feedback_dir.join("03.json"), "not JSON").unwrap();
    let mut skipped = args.clone();
    skipped.push("--skip-feedback".into());
    assert!(run(skipped).await.status.success());
    assert!(
        store
            .entry(&reviews, &review_id, false)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        store
            .metadata(&reviews, "000123", false)
            .await
            .unwrap()
            .unwrap()["unique_metadata"]["source"],
        "cli"
    );
    let audit = fixtures::audit_fixture();
    let bundle_id = fixtures::id(&audit.doc);
    let audit_dir = root.path().join("audit");
    write_bundle(&audit_dir, "manifest.json", audit);
    let args = remote(vec![
        "upload-audit".into(),
        "--track".into(),
        "quality-audit".into(),
        audit_dir.to_str().unwrap().into(),
    ]);
    let result = run(args).await;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(
        store
            .entry(&audits, &bundle_id, false)
            .await
            .unwrap()
            .is_some()
    );
    server.abort();
    provider.abort();
}

fn write_config(root: &Path, origin: &str, issuer: Option<&str>) -> String {
    let path = root.join("nexus.toml");
    let issuer = issuer
        .map(|url| format!("[auth]\noidc_issuer = {url:?}\n"))
        .unwrap_or_default();
    fs::write(
        &path,
        format!(
            r#"
[site]
public_origin = {origin:?}
cname = "nexus.example.org"
{issuer}
[[tracks]]
id = "signals"
kind = "live-feed"
title = "Signals"
short_title = "Signals"
description = "Live updates"

[[tracks]]
id = "dataset-review"
kind = "dandi"
title = "Dataset review"
short_title = "Review"
description = "Dataset evidence"
disclosure = true

[[tracks]]
id = "quality-audit"
kind = "audit"
title = "Quality audit"
short_title = "Audit"
description = "Audit evidence"
required_files = ["report.md"]
"#
        ),
    )
    .unwrap();
    path.to_str().unwrap().into()
}

#[tokio::test]
async fn verify_detects_tampered_artifacts() {
    let root = tempfile::tempdir().unwrap();
    let config = write_config(root.path(), "https://nexus.example.org", None);
    for (track, manifest, bundle) in [
        (
            "dataset-review",
            "review.json",
            fixtures::review_fixture("000123"),
        ),
        ("quality-audit", "manifest.json", fixtures::audit_fixture()),
    ] {
        let dir = root.path().join(track);
        let id = fixtures::id(&bundle.doc);
        write_bundle(&dir, manifest, bundle);
        let args = vec![
            "verify".into(),
            "--config".into(),
            config.clone(),
            "--track".into(),
            track.into(),
            dir.to_str().unwrap().into(),
        ];
        let verified = run(args.clone()).await;
        assert!(
            verified.status.success(),
            "{}",
            String::from_utf8_lossy(&verified.stderr)
        );
        assert!(String::from_utf8_lossy(&verified.stdout).contains(&id));
        fs::write(dir.join("report.md"), "tampered").unwrap();
        let rejected = run(args).await;
        assert!(!rejected.status.success());
        assert!(
            String::from_utf8_lossy(&rejected.stderr)
                .contains("content hash or declared length mismatch")
        );
    }
}

#[tokio::test]
async fn explicitly_named_live_feed_rejects_bundle_commands() {
    let root = tempfile::tempdir().unwrap();
    let config = write_config(root.path(), "https://nexus.example.org", None);
    for command in ["verify", "upload-review", "upload-audit"] {
        let output = run(vec![
            command.into(),
            "--config".into(),
            config.clone(),
            "--track".into(),
            "signals".into(),
            root.path().join("missing").to_str().unwrap().into(),
        ])
        .await;
        assert!(!output.status.success());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            stderr.contains("track signals is a live-feed track"),
            "{stderr}"
        );
    }
}

#[cfg(feature = "static-export")]
#[tokio::test]
async fn build_exports_curated_store() {
    let root = tempfile::tempdir().unwrap();
    let config = write_config(root.path(), "https://nexus.example.org", None);
    let store = root.path().join("store");
    let out = root.path().join("site");
    fs::create_dir_all(store.join("signals/feedback")).unwrap();
    fs::write(store.join("signals/feedback/unused.json"), "not JSON").unwrap();
    let reviews = store.join("dataset-review");
    let review = fixtures::review_fixture("000123");
    let review_id = fixtures::id(&review.doc);
    let report = review.files["report.md"].clone();
    write_bundle(&reviews.join("reviews/first"), "review.json", review);
    fs::create_dir_all(reviews.join("dandisets")).unwrap();
    let metadata = fixtures::metadata(json!({"source": "static fixture"}));
    fs::write(reviews.join("dandisets/000123.json"), metadata.to_string()).unwrap();
    fs::create_dir_all(reviews.join("feedback")).unwrap();
    let feedback = json!({
        "schema_version":"1", "feedback_id":"private-draft", "dandiset_id":"000123",
        "review_ids":[review_id], "quoted_finding_ids":[], "channel":"email", "status":"drafted",
        "events":[{"at":"2026-01-01T00:00:00Z","actor":"reviewer","status":"drafted"}]
    });
    let feedback_path = reviews.join("feedback/draft.json");
    fs::write(&feedback_path, feedback.to_string()).unwrap();
    let audit = fixtures::audit_fixture();
    let audit_id = fixtures::id(&audit.doc);
    let audit_report = audit.files["report.md"].clone();
    write_bundle(
        &store.join("quality-audit/bundles/first"),
        "manifest.json",
        audit,
    );
    let args = vec![
        "build".into(),
        "--config".into(),
        config,
        "--store".into(),
        store.to_str().unwrap().into(),
        "--out".into(),
        out.to_str().unwrap().into(),
    ];
    let run_build = || run_bin(env!("CARGO_BIN_EXE_nexus"), args.clone());
    let rejected = run_build().await;
    assert!(
        !rejected.status.success(),
        "an active disclosure hold must block export"
    );
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("active disclosure hold"));
    assert!(!out.exists());
    let mut feedback = feedback;
    feedback["status"] = json!("no_response_published");
    feedback["recipient"] = json!("private@example.test");
    feedback["first_notified_at"] = json!("2025-01-01T00:00:00Z");
    feedback["publish_eligible_at"] = json!("2025-01-31T00:00:00Z");
    feedback["published_at"] = json!("2025-01-31T00:00:00Z");
    feedback["events"] = json!([
        {"at":"2025-01-01T00:00:00Z","actor":"reviewer","status":"sent",
            "subject":{"review_ids":[review_id],"quoted_finding_ids":[]},
            "channel":"email","recipient":"private@example.test"},
        {"at":"2025-01-31T00:00:00Z","actor":"reviewer","status":"no_response_published"}
    ]);
    fs::write(feedback_path, feedback.to_string()).unwrap();
    let result = run_build().await;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(String::from_utf8_lossy(&result.stdout).contains("3 tracks"));
    let review_page = format!("dataset-review/reviews/{review_id}");
    let audit_page = format!("quality-audit/bundles/{audit_id}");
    for path in [
        "index.html",
        "method/index.html",
        "style.css",
        "fonts/source-serif-4-regular.woff2",
        "fonts/source-serif-4-italic.woff2",
        "fonts/source-serif-4-semibold.woff2",
        "fonts/ibm-plex-mono-regular.woff2",
        "fonts/ibm-plex-mono-medium.woff2",
        "sitemap.xml",
        "robots.txt",
        "llms.txt",
        "feed.xml",
        "signals/index.html",
        "dataset-review/index.html",
        "dataset-review/feed.xml",
        "dataset-review/rss.xml",
        "dataset-review/dandisets/000123/index.html",
        "dataset-review/data/results.tsv",
        "dataset-review/data/results.spreadsheet.tsv",
        "dataset-review/data/impact.json",
        "dataset-review/schema/review-1.json",
        "dataset-review/schema/dandiset-1.json",
        "dataset-review/schema/feedback-1.json",
        "quality-audit/index.html",
        "quality-audit/feed.xml",
        "quality-audit/rss.xml",
        &format!("{review_page}/index.html"),
        &format!("{review_page}/citation.cff"),
        &format!("{review_page}/citation.bib"),
        &format!("{audit_page}/index.html"),
        &format!("{audit_page}/citation.cff"),
        &format!("{audit_page}/citation.bib"),
    ] {
        assert!(
            fs::metadata(out.join(path))
                .unwrap_or_else(|err| panic!("{path}: {err}"))
                .len()
                > 0
        );
    }
    let llms = fs::read_to_string(out.join("llms.txt")).unwrap();
    assert!(llms.contains("/signals/feed.xml"));
    assert!(!llms.contains("/api/public/v1/"));
    let mut pending = vec![out.clone()];
    while let Some(path) = pending.pop() {
        if path.is_dir() {
            pending.extend(
                fs::read_dir(path)
                    .unwrap()
                    .map(|entry| entry.unwrap().path()),
            );
        } else if path.extension().is_some_and(|ext| ext == "html") {
            let html = fs::read_to_string(&path).unwrap();
            assert!(!html.contains("href=\"/admin"), "{}", path.display());
            assert!(!html.contains("private@example.test"), "{}", path.display());
        }
    }
    assert_eq!(
        fs::read_to_string(out.join("CNAME")).unwrap(),
        "nexus.example.org\n"
    );
    let impact = fs::read(out.join("dataset-review/data/impact.json")).unwrap();
    assert_eq!(
        nexus_core::parse_json(&impact).unwrap()["n_feedback_sent"],
        1
    );
    for (track, bytes) in [("dataset-review", report), ("quality-audit", audit_report)] {
        assert_eq!(
            fs::read(out.join(format!("{track}/artifacts/{}", nexus_core::sha256(&bytes))))
                .unwrap(),
            bytes
        );
    }
}
