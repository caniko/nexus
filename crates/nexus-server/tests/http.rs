#![cfg(all(
    feature = "brick-dandi",
    feature = "brick-audit",
    feature = "brick-disclosure"
))]

mod common;
#[path = "http/feedback_projection.rs"]
mod feedback_projection;
#[path = "http/highlights.rs"]
mod highlights;
#[path = "http/live.rs"]
mod live;
#[path = "http/pilots.rs"]
mod pilots;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use common::*;
use nexus_core::{
    AuditBundle, DandisetMetadata, FILE_LIMIT, ReviewBundle, canonical_json_bytes,
    feedback::FeedbackRecord, now, parse_json, sha256,
};
use nexus_server::db::{
    Action, AdminEntryQuery, AdminTokenQuery, Credential, MemoryStore, NexusStore, Package,
    PgStore, PublicationApproval, StoreError, Token,
};
use serde_json::{Value, json};
use std::sync::{Arc, atomic::Ordering};
use tower::ServiceExt;

fn request(method: Method, path: &str) -> axum::http::request::Builder {
    Request::builder().method(method).uri(path)
}

async fn send(
    router: &Router,
    request: axum::http::request::Builder,
    body: impl Into<Body>,
) -> axum::response::Response {
    router
        .clone()
        .oneshot(request.body(body.into()).unwrap())
        .await
        .unwrap()
}

async fn text(response: axum::response::Response) -> String {
    String::from_utf8(
        to_bytes(response.into_body(), 40 * 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap()
}

async fn get(router: &Router, path: &str, cookie: Option<&str>) -> axum::response::Response {
    let mut r = request(Method::GET, path);
    if let Some(c) = cookie {
        r = r.header(header::COOKIE, c);
    }
    send(router, r, Body::empty()).await
}

async fn put(router: &Router, path: &str, token: &str, data: &Value) -> StatusCode {
    send(
        router,
        request(Method::PUT, path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json"),
        data.to_string(),
    )
    .await
    .status()
}

async fn form(
    router: &Router,
    path: &str,
    cookie: &str,
    data: &[(&str, &str)],
) -> axum::response::Response {
    let body: String = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(data)
        .finish();
    send(
        router,
        request(Method::POST, path)
            .header(header::COOKIE, cookie)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded"),
        body,
    )
    .await
}

async fn whoami(router: &Router, token: &str) -> axum::response::Response {
    send(
        router,
        request(Method::GET, "/api/v1/whoami")
            .header(header::AUTHORIZATION, format!("Bearer {token}")),
        Body::empty(),
    )
    .await
}

#[tokio::test]
async fn superseded_reviews_do_not_count_or_win_publication_ties() {
    let store = Arc::new(MemoryStore::default());
    let principal = store
        .provision_principal("reviewer", "mock://issuer/", "reviewer")
        .await
        .unwrap();
    let credential = Credential::principal(&principal.id);
    let mut older = review_fixture("000123");
    older.doc["findings"][0]["statement_md"] = json!("Superseded finding");
    let older_id = id(&older.doc);
    let mut newer = older.clone();
    newer.doc["supersedes"] = json!(older_id);
    newer.doc["asset_selection"]["scope"] = json!("nwb");
    newer.doc["asset_selection"]["policy"] = json!("sample");
    newer.doc["findings"][0]["statement_md"] = json!("Replacement finding");
    newer.doc["findings"][0]["metric"] = json!("flag_rate");
    newer.doc["findings"][0]["value"] = json!(0.4);
    newer.doc["findings"][0]["threshold"] = json!(0.2);
    newer.doc["contributor"] = json!({
        "name": "Ada Example", "affiliation": "Example Lab",
        "orcid": "0000-0001-2345-6789", "handle": "ada-reviewer",
    });
    let deliverable = sha256(&newer.files["artifacts/report.html"]);
    newer.doc["improvements"] = json!([{
        "id": "i01", "kind": "metadata_fix", "addresses": ["f01"],
        "description_md": "Added **quality labels**.", "metric": "flag_rate",
        "before": 0.4, "after": 0, "deliverable_sha256": deliverable,
    }]);
    // Find a replacement whose hash loses the old timestamp/ID tie-break.
    let newer_id = (0..256)
        .find_map(|variant| {
            newer.doc["unique_metadata"] = json!({"variant": variant});
            let hash = id(&newer.doc);
            (hash < older_id).then_some(hash)
        })
        .expect("replacement must sort before its predecessor");
    let published_at = 1_800_000_000;
    for (review_id, review) in [(&older_id, older), (&newer_id, newer)] {
        store
            .put(
                credential,
                &REVIEWS,
                Package::Review(ReviewBundle::validate(review_id, review).unwrap()),
            )
            .await
            .unwrap();
        for action in [Action::Accept, Action::Publish] {
            store
                .moderate(
                    credential,
                    &REVIEWS,
                    review_id,
                    action,
                    published_at,
                    PublicationApproval::default(),
                )
                .await
                .unwrap();
        }
    }
    let mut draft = review_fixture("000123");
    draft.doc["supersedes"] = json!(newer_id);
    let draft_id = id(&draft.doc);
    store
        .put(
            credential,
            &REVIEWS,
            Package::Review(ReviewBundle::validate(&draft_id, draft).unwrap()),
        )
        .await
        .unwrap();
    let (oidc, _provider) = mock_oidc().await;
    let router = app(store.clone(), &oidc, false).await;
    let index = get(&router, "/reviews", None).await;
    assert_eq!(index.status(), StatusCode::OK);
    let index = text(index).await;
    let subject = get(&router, "/reviews/subjects/000123", None).await;
    assert_eq!(subject.status(), StatusCode::OK);
    let subject = text(subject).await;
    assert!(index.contains("<dt>Findings recorded</dt><dd>1</dd>"));
    assert!(index.contains("; Findings: 1; Human-verified findings: 1;"));
    assert!(index.contains("Sample of NWB assets"));
    assert!(subject.contains("href=\"http://127.0.0.1:8780/reviews/dandisets/000123\""));
    assert!(subject.contains(&format!(
        "<p>Source: <a href=\"/reviews/reviews/{newer_id}\">0.261001.1234 · 2026-10-04 · Published"
    )));
    assert!(subject.contains("Replacement finding"));
    assert!(!subject.contains("Superseded finding"));
    let older_page = get(&router, &format!("/reviews/reviews/{older_id}"), None).await;
    assert_eq!(older_page.status(), StatusCode::OK);
    assert!(text(older_page).await.contains(&format!(
        "Superseded by</strong> <a class=\"hash\" href=\"/reviews/reviews/{newer_id}\""
    )));
    let newer_page = get(&router, &format!("/reviews/reviews/{newer_id}"), None).await;
    assert_eq!(newer_page.status(), StatusCode::OK);
    let newer_page = text(newer_page).await;
    assert!(!newer_page.contains("Superseded by"));
    assert!(!newer_page.contains(&draft_id));
    for expected in [
        "<h2>Improvements</h2>",
        "<strong>metadata_fix</strong>",
        "Added <strong>quality labels</strong>.",
        "href=\"#finding-f01\">f01</a>",
        "id=\"finding-f01\"",
        "<dt>Before</dt><dd>0.4</dd><dt>After</dt><dd>0</dd>",
        "<dt>Severity</dt><dd>minor</dd><dt>Scope</dt><dd>dandiset</dd>",
        "<dt>Value</dt><dd>0.4</dd><dt>Threshold</dt><dd>0.2</dd>",
        "<dt>Name</dt><dd>Ada Example</dd>",
        "<dt>Affiliation</dt><dd>Example Lab</dd>",
        "<dt>ORCID</dt><dd>0000-0001-2345-6789</dd>",
        "<dt>Handle</dt><dd>ada-reviewer</dd>",
        &format!(
            "Deliverable: <a download=\"artifacts/report.html\" href=\"/reviews/artifacts/{deliverable}\""
        ),
        &format!("<dt>Supersedes</dt><dd><a class=\"hash\" href=\"/reviews/reviews/{older_id}\""),
    ] {
        assert!(newer_page.contains(expected), "missing {expected}");
    }
    store
        .moderate(
            credential,
            &REVIEWS,
            &older_id,
            Action::Unpublish,
            now(),
            PublicationApproval::default(),
        )
        .await
        .unwrap();
    let path = format!("/reviews/reviews/{newer_id}");
    let link =
        format!("<dt>Supersedes</dt><dd><a class=\"hash\" href=\"/reviews/reviews/{older_id}\"");
    let public = text(get(&router, &path, None).await).await;
    assert!(public.contains(&format!(
        "<dt>Supersedes</dt><dd><code class=\"hash\">{older_id}</code></dd>"
    )));
    assert!(!public.contains(&link));
    let cookie = login_cookie(&router, &oidc).await;
    assert!(
        text(get(&router, &path, Some(&cookie)).await)
            .await
            .contains(&link)
    );
}

#[tokio::test]
async fn audit_ledger_paginates_filtered_results_without_a_status_dropdown() {
    let store = Arc::new(MemoryStore::default());
    let principal = store
        .provision_principal("reviewer", "mock://issuer/", "reviewer")
        .await
        .unwrap();
    let credential = Credential::principal(&principal.id);
    for n in 0..101 {
        let mut upload = audit_fixture();
        upload.doc["title"] = json!(format!("Fixture bundle {n:03}"));
        let id = id(&upload.doc);
        let bundle =
            AuditBundle::validate_for_track(&AUDITS.audit_spec().unwrap(), &id, upload).unwrap();
        store
            .put(credential, &AUDITS, Package::Audit(bundle))
            .await
            .unwrap();
        store
            .moderate(
                credential,
                &AUDITS,
                &id,
                Action::Publish,
                n,
                PublicationApproval::default(),
            )
            .await
            .unwrap();
    }
    let (oidc, _provider) = mock_oidc().await;
    let nexus = app(store, &oidc, false).await;
    let first = text(get(&nexus, "/audits?q=Fixture&sort=title", None).await).await;
    assert_eq!(first.matches("/audits/bundles/").count(), 100);
    assert!(first.contains("Fixture bundle 000"));
    assert!(!first.contains("Fixture bundle 100"));
    assert!(!first.contains("<select name=\"status\""));
    assert!(!first.contains("Previous results"));
    assert!(first.contains("aria-label=\"Result pages\""));
    assert!(first.contains("href=\"/audits?q=Fixture&#38;sort=title&#38;page=1\">Next results"));
    let second = text(get(&nexus, "/audits?q=Fixture&sort=title&page=1", None).await).await;
    assert_eq!(second.matches("/audits/bundles/").count(), 1);
    assert!(second.contains("Fixture bundle 100"));
    assert!(
        second.contains("href=\"/audits?q=Fixture&#38;sort=title&#38;page=0\">Previous results")
    );
    assert!(!second.contains("Next results"));
    let default = text(get(&nexus, "/audits", None).await).await;
    assert!(default.contains("href=\"/audits?page=1\">Next results"));
}

#[tokio::test]
async fn editorial_public_routes() {
    let (oidc, _server) = mock_oidc().await;
    let router = app(Arc::new(MemoryStore::default()), &oidc, false).await;
    let tracker = send(
        &router,
        request(Method::GET, "/reviews?q=not-a-canonical-query")
            .header(header::HOST, "untrusted.example"),
        Body::empty(),
    )
    .await;
    assert_strict_html(&tracker);
    let tracker = text(tracker).await;
    assert!(tracker.contains("<link rel=\"canonical\" href=\"http://127.0.0.1:8780/reviews\">"));
    let home = text(get(&router, "/", None).await).await;
    assert_eq!(
        hidden(&home, "<meta name=\"description\" content=\"", '"'),
        "Open evidence for scientific work."
    );
    let description = hidden(&tracker, "<meta name=\"description\" content=\"", '"');
    assert!(!description.is_empty());
    assert_ne!(description, "Open evidence for scientific work.");
    assert!(tracker.contains("property=\"og:title\""));
    assert!(tracker.contains("property=\"og:description\""));
    assert!(tracker.contains("property=\"og:url\" content=\"http://127.0.0.1:8780/reviews\""));
    assert!(tracker.contains("href=\"/favicon.svg\""));
    assert!(tracker.contains("href=\"/auth/login?next=%2Freviews\""));
    assert!(home.contains("href=\"/auth/login\""));
    assert!(!tracker.contains("href=\"/auth/logout\""));
    assert!(!tracker.contains("href=\"/admin\""));
    assert!(!tracker.contains("untrusted.example"));
    let icon = get(&router, "/favicon.svg", None).await;
    assert_strict_html(&icon);
    assert_eq!(icon.headers()[header::CONTENT_TYPE], "image/svg+xml");
    assert!(text(icon).await.starts_with("<svg "));
    for (path, marker) in [
        ("/style.css", "tartan-layout"),
        ("/method", "SHA-256"),
        ("/method", "nexus-upload login"),
        ("/reviews/method", "nexus-upload upload-review"),
        ("/audits/method", "nexus-upload upload-audit"),
        ("/", "<figure class=\"plot\"><svg"),
        (
            "/reviews?q=unknown&status=pass&sort=title",
            "class=\"filters\"",
        ),
        ("/audits?status=published&sort=title", "class=\"filters\""),
        ("/sitemap.xml", "<urlset"),
        ("/robots.txt", "Disallow: /admin"),
        ("/llms.txt", "/method"),
        ("/feed.xml", "http://www.w3.org/2005/Atom"),
        ("/reviews/feed.xml", "http://www.w3.org/2005/Atom"),
        ("/audits/rss.xml", "<rss version=\"2.0\""),
    ] {
        let response = get(&router, path, None).await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        assert!(text(response).await.contains(marker), "{path}: {marker}");
    }
    for filename in [
        "source-serif-4-regular.woff2",
        "source-serif-4-italic.woff2",
        "source-serif-4-semibold.woff2",
        "ibm-plex-mono-regular.woff2",
        "ibm-plex-mono-medium.woff2",
    ] {
        let response = get(&router, &format!("/fonts/{filename}"), None).await;
        assert_eq!(response.headers()[header::CONTENT_TYPE], "font/woff2");
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "public, max-age=31536000, immutable"
        );
        assert!(
            response.headers()[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .contains("font-src 'self'")
        );
        assert!(
            to_bytes(response.into_body(), 1_000_000)
                .await
                .unwrap()
                .starts_with(b"wOF2")
        );
    }
}

fn assert_strict_html(response: &axum::response::Response) {
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        response.headers()[header::CONTENT_SECURITY_POLICY],
        "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    );
}

async fn assert_action_html(
    response: axum::response::Response,
    status: StatusCode,
    url: &str,
    action: &str,
) -> String {
    assert_eq!(response.status(), status);
    assert_strict_html(&response);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "text/html; charset=utf-8"
    );
    let page = text(response).await;
    assert!(page.contains("content=\"noindex, nofollow\""));
    assert!(page.contains(&format!("href=\"{url}\">{action}</a>")));
    page
}

async fn sign_in_error_html(response: axum::response::Response, login: &str) -> String {
    assert_strict_html(&response);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "text/html; charset=utf-8"
    );
    assert!(!response.headers().contains_key(header::LOCATION));
    let page = text(response).await;
    let mut links = page
        .split("href=\"")
        .skip(1)
        .map(|attribute| attribute.split_once('"').unwrap().0)
        .filter(|href| href.starts_with("/auth/login"));
    assert_eq!(links.next(), Some(login));
    assert_eq!(links.next(), Some(login));
    assert_eq!(links.next(), None);
    page
}

async fn begin(router: &Router, oidc: &Mock) -> (String, String) {
    begin_at(router, oidc, "/auth/login").await
}

async fn begin_at(router: &Router, oidc: &Mock, login: &str) -> (String, String) {
    let response = get(router, login, None).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let location = url::Url::parse(response.headers()[header::LOCATION].to_str().unwrap()).unwrap();
    let query: std::collections::HashMap<_, _> = location.query_pairs().into_owned().collect();
    assert_eq!(query["code_challenge_method"], "S256");
    assert_eq!(query["client_id"], "nexus-web");
    *oidc.nonce.lock().unwrap() = Some((query["nonce"].clone(), query["code_challenge"].clone()));
    let binding = response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    (
        format!("/auth/callback?code=mock-web-code&state={}", query["state"]),
        binding,
    )
}

fn assert_redirect(response: &axum::response::Response, target: &str) {
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], target);
}

fn hidden(html: &str, prefix: &str, end: char) -> String {
    html.split_once(prefix)
        .unwrap()
        .1
        .split(end)
        .next()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn admin_gets_redirect_before_route_and_query_validation() {
    let (oidc, server) = mock_oidc().await;
    let router = app_with(
        Arc::new(MemoryStore::default()),
        &oidc,
        true,
        nexus_core::NexusConfig {
            tracks: vec![track("sorrel", nexus_core::TrackKind::Dandi, false)],
            ..Default::default()
        },
        Default::default(),
    )
    .await;

    for (path, next, status) in [
        ("/admin/sorrel", "%2Fadmin%2Fsorrel", StatusCode::OK),
        (
            "/admin/sorrel?foo=1",
            "%2Fadmin%2Fsorrel%3Ffoo%3D1",
            StatusCode::OK,
        ),
        (
            "/admin/nonexistent",
            "%2Fadmin%2Fnonexistent",
            StatusCode::NOT_FOUND,
        ),
        ("/admin/", "%2Fadmin%2F", StatusCode::NOT_FOUND),
        (
            "/admin/sorrel?state=pending&state=accepted",
            "%2Fadmin%2Fsorrel%3Fstate%3Dpending%26state%3Daccepted",
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let target = format!("/auth/login?next={next}");
        let response = get(&router, path, None).await;
        assert_redirect(&response, &target);
        assert!(!response.headers().contains_key(header::SET_COOKIE));
        let (callback, binding) = begin_at(&router, &oidc, &target).await;
        let response = get(&router, &callback, Some(&binding)).await;
        assert_redirect(&response, path);
        let cookie = response.headers()[header::SET_COOKIE].to_str().unwrap();
        let cookie = cookie.split(';').next().unwrap();
        let page = get(&router, path, Some(cookie)).await;
        assert_eq!(page.status(), status);
        if status == StatusCode::NOT_FOUND {
            assert_strict_html(&page);
            assert!(text(page).await.contains("<h1>Not Found</h1>"));
        }
    }

    let stale = get(&router, "/admin", Some("__Host-nexus_session=invalid")).await;
    assert_redirect(&stale, "/auth/login?next=%2Fadmin");
    assert_eq!(
        stale.headers()[header::SET_COOKIE],
        "__Host-nexus_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure"
    );
    assert_redirect(
        &get(&router, "/admin/tokens", None).await,
        "/auth/login?next=%2Fadmin%2Ftokens",
    );
    let bearer = send(
        &router,
        request(Method::GET, "/admin/sorrel").header(header::AUTHORIZATION, "Bearer upload"),
        Body::empty(),
    )
    .await;
    assert_eq!(bearer.status(), StatusCode::FORBIDDEN);
    assert!(!bearer.headers().contains_key(header::LOCATION));
    let post = form(&router, "/admin/tokens", "", &[]).await;
    assert_eq!(post.status(), StatusCode::UNAUTHORIZED);
    assert!(!post.headers().contains_key(header::LOCATION));
    assert!(text(post).await.contains("authentication required"));

    oidc.ordinary_browser.store(true, Ordering::Relaxed);
    let ordinary = login_cookie(&router, &oidc).await;
    let page = get(&router, "/admin/sorrel", Some(&ordinary)).await;
    assert_eq!(page.status(), StatusCode::FORBIDDEN);
    assert!(!page.headers().contains_key(header::LOCATION));
    assert_strict_html(&page);
    let page = text(page).await;
    assert!(page.contains("Your account does not have reviewer or administrator permissions."));
    assert!(page.contains("href=\"/auth/logout\""));
    assert!(!page.contains("href=\"/auth/login"));
    server.abort();
}

#[tokio::test]
async fn signed_out_post_signs_in_at_home_instead_of_returning_to_the_post_route() {
    let (oidc, server) = mock_oidc().await;
    let router = app(Arc::new(MemoryStore::default()), &oidc, true).await;
    let post = form(
        &router,
        "/admin/principals/00000000-0000-0000-0000-000000000000/disable",
        "",
        &[],
    )
    .await;
    assert_eq!(post.status(), StatusCode::UNAUTHORIZED);
    let page = sign_in_error_html(post, "/auth/login").await;
    assert!(!page.contains("/admin/principals/"));

    let (callback, binding) = begin_at(&router, &oidc, "/auth/login").await;
    let response = get(&router, &callback, Some(&binding)).await;
    assert_redirect(&response, "/");
    let cookie = response.headers()[header::SET_COOKIE].to_str().unwrap();
    let cookie = cookie.split(';').next().unwrap();
    assert_eq!(
        get(&router, "/", Some(cookie)).await.status(),
        StatusCode::OK
    );
    server.abort();
}

#[tokio::test]
async fn logout_clears_stale_cookies_but_requires_csrf_for_live_sessions() {
    let (oidc, server) = mock_oidc().await;
    let store = Arc::new(MemoryStore::default());
    let router = app(store.clone(), &oidc, true).await;
    let logout = "/auth/logout";
    let stale = "__Host-nexus_session=invalid";
    let clear = "__Host-nexus_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure";
    let post = || {
        request(Method::POST, logout)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
    };
    let response = send(&router, request(Method::POST, logout), "").await;
    assert_redirect(&response, "/");
    assert!(!response.headers().contains_key(header::SET_COOKIE));
    let response = send(&router, post(), "").await;
    assert_redirect(&response, "/");
    assert!(!response.headers().contains_key(header::SET_COOKIE));
    let response = send(
        &router,
        request(Method::POST, logout).header(header::COOKIE, stale),
        "",
    )
    .await;
    assert_redirect(&response, "/");
    assert_eq!(response.headers()[header::SET_COOKIE], clear);
    let response = form(&router, logout, stale, &[]).await;
    assert_redirect(&response, "/");
    assert_eq!(response.headers()[header::SET_COOKIE], clear);
    for cookie in [None, Some(stale)] {
        let mut req = request(Method::POST, logout).header(header::AUTHORIZATION, "Bearer upload");
        if let Some(cookie) = cookie {
            req = req.header(header::COOKIE, cookie);
        }
        let response = send(&router, req, "").await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(!response.headers().contains_key(header::SET_COOKIE));
    }

    let cookie_id = |cookie: &str| {
        let raw = cookie.split_once('=').unwrap().1.split_once('.').unwrap().0;
        sha256(raw.as_bytes())
    };
    let (cookie, csrf) = session(&router, &oidc).await;
    let id = cookie_id(&cookie);
    let response = form(&router, logout, &cookie, &[("csrf", "wrong")]).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(!response.headers().contains_key(header::SET_COOKIE));
    assert!(store.session(&id).await.unwrap().is_some());
    let response = form(&router, logout, &cookie, &[("csrf", &csrf)]).await;
    assert_redirect(&response, "/");
    assert_eq!(response.headers()[header::SET_COOKIE], clear);
    assert!(store.session(&id).await.unwrap().is_none());

    let cookie = login_cookie(&router, &oidc).await;
    let id = cookie_id(&cookie);
    let mut expired = store.session(&id).await.unwrap().unwrap();
    store.delete_session(&id).await.unwrap();
    let expiry = now() - 1;
    expired.expires_at = expiry;
    store.create_session(expired, expiry - 1).await.unwrap();
    let response = form(&router, logout, &cookie, &[]).await;
    assert_redirect(&response, "/");
    assert_eq!(response.headers()[header::SET_COOKIE], clear);
    server.abort();
}

#[tokio::test]
async fn login_rejects_unsafe_returns_and_skips_oidc_when_signed_in() {
    let (oidc, server) = mock_oidc().await;
    let router = app(Arc::new(MemoryStore::default()), &oidc, true).await;
    let long = format!("/{}", "x".repeat(2048));
    for next in [
        "//evil.com",
        "/\\evil.com",
        "https://evil.com",
        "/reviews\\other",
        "/auth/logout",
        "/auth/login",
        "/auth/callback",
        "/auth/logout/other",
        "/auth/login?next=/",
        "/auth/callback#fragment",
        "/./auth/login",
        "/\nreviews",
        "/\u{7f}",
        &long,
    ] {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("next", next)
            .finish();
        let login = format!("/auth/login?{query}");
        let (callback, binding) = begin_at(&router, &oidc, &login).await;
        assert_redirect(&get(&router, &callback, Some(&binding)).await, "/");
    }

    let cookie = login_cookie(&router, &oidc).await;
    for (query, target) in [
        ("%2Freviews%3Fsort%3Dtitle", "/reviews?sort=title"),
        ("%2F%2Fevil.com", "/"),
    ] {
        let response = get(&router, &format!("/auth/login?next={query}"), Some(&cookie)).await;
        assert_redirect(&response, target);
        assert!(!response.headers().contains_key(header::SET_COOKIE));
    }
    assert_redirect(&get(&router, "/auth/logout", None).await, "/");
    server.abort();
}

const FILTERED_ADMIN_LOGIN: &str = "/auth/login?next=%2Fadmin%2Fsorrel%3Fstate%3Dpending";
const CLEAR_OIDC_BINDING: &str =
    "__Host-nexus_oidc=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure";

#[tokio::test]
async fn oidc_code_callback_preserves_retry_only_after_consuming_bound_state() {
    let (oidc, server) = mock_oidc().await;
    let router = app(Arc::new(MemoryStore::default()), &oidc, true).await;
    let (callback, binding) = begin_at(&router, &oidc, FILTERED_ADMIN_LOGIN).await;
    let callback = callback.replace("mock-web-code", "exchange-failure");
    let unbound = get(&router, &callback, None).await;
    assert_eq!(unbound.status(), StatusCode::UNAUTHORIZED);
    assert!(!unbound.headers().contains_key(header::SET_COOKIE));
    sign_in_error_html(unbound, "/auth/login").await;
    let failed = get(&router, &callback, Some(&binding)).await;
    assert_eq!(failed.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(failed.headers()[header::SET_COOKIE], CLEAR_OIDC_BINDING);
    let page = sign_in_error_html(failed, FILTERED_ADMIN_LOGIN).await;
    assert!(page.contains("Sign-in could not be completed."));
    assert!(page.contains("Try signing in again"));
    let replay = get(&router, &callback, Some(&binding)).await;
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
    assert!(!replay.headers().contains_key(header::SET_COOKIE));
    sign_in_error_html(replay, "/auth/login").await;
    assert_eq!(oidc.exchange_count.load(Ordering::Relaxed), 1);
    server.abort();
}

#[tokio::test]
async fn full_login_queue_preserves_only_sanitized_retry_links() {
    let (oidc, server) = mock_oidc().await;
    let router = app_with(
        Arc::new(MemoryStore::default()),
        &oidc,
        true,
        nexus_core::NexusConfig::default(),
        nexus_server::web::RateLimit::new(1_000, 1_100).unwrap(),
    )
    .await;
    for _ in 0..1024 {
        let response = get(&router, "/auth/login", None).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
    }
    for (path, retry) in [
        (FILTERED_ADMIN_LOGIN, FILTERED_ADMIN_LOGIN),
        ("/auth/login?next=%2F%2Fexample.test", "/auth/login"),
    ] {
        let response = get(&router, path, None).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(!response.headers().contains_key(header::SET_COOKIE));
        let page = sign_in_error_html(response, retry).await;
        assert!(page.contains("content=\"noindex, nofollow\""));
        assert!(page.contains(&format!("href=\"{retry}\">Try signing in again</a>")));
    }
    server.abort();
}

#[tokio::test]
async fn oidc_callback_provider_timeout_clears_binding_and_preserves_retry() {
    let (oidc, server) = mock_oidc().await;
    let store = Arc::new(MemoryStore::default());
    let router = app(store.clone(), &oidc, true).await;
    let (callback, binding) = begin_at(&router, &oidc, FILTERED_ADMIN_LOGIN).await;
    let stalled = callback.replace("mock-web-code", "stall-exchange");
    let stalled_request = get(&router, &stalled, Some(&binding));
    tokio::pin!(stalled_request);
    tokio::select! {
        () = oidc.stalled_exchange.notified() => {}
        response = &mut stalled_request => panic!("exchange did not stall: {}", response.status()),
    }
    tokio::time::pause();
    let response = stalled_request.await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .count(),
        1
    );
    assert_eq!(response.headers()[header::SET_COOKIE], CLEAR_OIDC_BINDING);
    sign_in_error_html(response, FILTERED_ADMIN_LOGIN).await;
    let replay = get(&router, &callback, Some(&binding)).await;
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
    assert!(!replay.headers().contains_key(header::SET_COOKIE));
    assert_eq!(oidc.exchange_count.load(Ordering::Relaxed), 1);
    assert!(store.list_principals().await.unwrap().is_empty());
    server.abort();
}

#[tokio::test]
async fn oidc_error_callback_clears_the_cookie_only_when_it_consumes_bound_state() {
    let (oidc, server) = mock_oidc().await;
    let router = app(Arc::new(MemoryStore::default()), &oidc, true).await;
    let (_, other_binding) = begin_at(&router, &oidc, FILTERED_ADMIN_LOGIN).await;
    let oversize_code = format!("&code={}", "x".repeat(4097));
    for (provider_query, status, message) in [
        (
            "&error=access_denied&error_description=do-not-echo",
            StatusCode::FORBIDDEN,
            "Sign-in was denied.",
        ),
        (
            "",
            StatusCode::UNAUTHORIZED,
            "Sign-in could not be completed.",
        ),
        (
            "&code=",
            StatusCode::UNAUTHORIZED,
            "Sign-in could not be completed.",
        ),
        (
            oversize_code.as_str(),
            StatusCode::UNAUTHORIZED,
            "Sign-in could not be completed.",
        ),
    ] {
        let exchanges_before = oidc.exchange_count.load(Ordering::Relaxed);
        let (callback, binding) = begin_at(&router, &oidc, FILTERED_ADMIN_LOGIN).await;
        let state = callback.split_once("&state=").unwrap().1;
        let bound_query = format!("/auth/callback?state={state}&next=%2Fevil{provider_query}");
        let no_state = format!("/auth/callback?next=%2Fevil{provider_query}");
        for (path, cookie, consumes) in [
            (bound_query.as_str(), None, false),
            (bound_query.as_str(), Some(other_binding.as_str()), false),
            (no_state.as_str(), Some(binding.as_str()), false),
            (bound_query.as_str(), Some(binding.as_str()), true),
        ] {
            let response = get(&router, path, cookie).await;
            assert_eq!(response.status(), status);
            let login = if consumes {
                assert_eq!(response.headers()[header::SET_COOKIE], CLEAR_OIDC_BINDING);
                FILTERED_ADMIN_LOGIN
            } else {
                assert!(!response.headers().contains_key(header::SET_COOKIE));
                "/auth/login"
            };
            let page = sign_in_error_html(response, login).await;
            assert!(page.contains(message));
            assert!(page.contains("Try signing in again"));
            assert!(!page.contains("do-not-echo"));
        }
        let replay = get(&router, &callback, Some(&binding)).await;
        assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
        assert!(!replay.headers().contains_key(header::SET_COOKIE));
        sign_in_error_html(replay, "/auth/login").await;
        assert_eq!(
            oidc.exchange_count.load(Ordering::Relaxed),
            exchanges_before
        );
    }
    assert_eq!(oidc.exchange_count.load(Ordering::Relaxed), 0);
    for query in ["", "?error=server_error", "?code=mock-web-code"] {
        let response = get(&router, &format!("/auth/callback{query}"), None).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(!response.headers().contains_key(header::SET_COOKIE));
        assert!(
            text(response)
                .await
                .contains("Sign-in could not be completed.")
        );
    }
    server.abort();
}

#[tokio::test]
async fn browser_session_self_service() {
    session_self_service(Arc::new(MemoryStore::default())).await;
}

async fn session_self_service(store: Arc<dyn NexusStore>) {
    const PATH: &str = "/auth/sessions";
    const REVOKE: &str = "/auth/sessions/revoke";
    const REVOKE_OTHERS: &str = "/auth/sessions/revoke-others";
    const SELECTOR: &str = "name=\"selector\" value=\"";

    let (oidc, server) = mock_oidc().await;
    let router = app(store.clone(), &oidc, true).await;
    assert_action_html(
        get(&router, PATH, None).await,
        StatusCode::UNAUTHORIZED,
        "/auth/login",
        "Sign in",
    )
    .await;
    oidc.ordinary_browser.store(true, Ordering::Relaxed);
    let current = login_cookie(&router, &oidc).await;
    let first = login_cookie(&router, &oidc).await;
    let second = login_cookie(&router, &oidc).await;
    oidc.ordinary_browser.store(false, Ordering::Relaxed);
    let different_user = login_cookie(&router, &oidc).await;
    let different_user_peer = login_cookie(&router, &oidc).await;

    let now = now();
    let mut seeded = Vec::new();
    for (cookie, ttl) in [
        (&current, 60),
        (&first, 120),
        (&second, 120),
        (&different_user, 180),
        (&different_user_peer, 240),
    ] {
        let raw = cookie.split_once('=').unwrap().1.split_once('.').unwrap().0;
        let id = sha256(raw.as_bytes());
        let mut row = store.session(&id).await.unwrap().unwrap();
        store.delete_session(&id).await.unwrap();
        row.expires_at = now + ttl;
        store.create_session(row.clone(), now).await.unwrap();
        seeded.push(row);
    }
    let [caller, first_row, second_row, foreign, foreign_peer] = seeded.as_slice() else {
        unreachable!();
    };
    let expired = nexus_server::db::Session {
        id: "f".repeat(64),
        principal_id: caller.principal_id.clone(),
        csrf: "expired-csrf".into(),
        reviewer: false,
        pilot: false,
        phemus_user: false,
        verified_email: None,
        expires_at: now,
    };
    store.create_session(expired.clone(), now).await.unwrap();

    let response = get(&router, PATH, Some(&current)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_strict_html(&response);
    let page = text(response).await;
    assert!(page.contains("content=\"noindex, nofollow\""));
    assert!(!page.contains("Reviewer console"));
    let current_badge = page.find("Current session").unwrap();
    assert!(current_badge < page.find(SELECTOR).unwrap());
    assert_eq!(page.matches("<time ").count(), 3);
    assert_eq!(page.matches("Sign out other sessions").count(), 1);
    for row in [caller, first_row, second_row] {
        let expiry = chrono::DateTime::from_timestamp(row.expires_at, 0)
            .unwrap()
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        assert!(page.contains(&format!("<time datetime=\"{expiry}\">{expiry}</time>")));
    }
    for row in [
        caller,
        first_row,
        second_row,
        foreign,
        foreign_peer,
        &expired,
    ] {
        assert!(!page.contains(&row.id));
        if row.id != caller.id {
            assert!(!page.contains(&row.csrf));
        }
    }
    for cookie in [
        &current,
        &first,
        &second,
        &different_user,
        &different_user_peer,
    ] {
        assert!(!page.contains(cookie.split_once('=').unwrap().1));
    }
    let other_page = text(get(&router, PATH, Some(&different_user)).await).await;
    let foreign_selector = hidden(&other_page, SELECTOR, '"');
    let selectors: Vec<_> = page
        .split(SELECTOR)
        .skip(1)
        .map(|part| part.split_once('"').unwrap().0)
        .collect();
    assert_eq!(selectors.len(), 2);
    let csrf = caller.csrf.as_str();
    for path in [REVOKE, REVOKE_OTHERS] {
        for data in [vec![("selector", selectors[0])], vec![("csrf", "wrong")]] {
            assert_eq!(
                form(&router, path, &current, &data).await.status(),
                StatusCode::FORBIDDEN
            );
        }
        let bearer = send(
            &router,
            request(Method::POST, path)
                .header(header::COOKIE, &current)
                .header(header::AUTHORIZATION, "Bearer not-a-browser-session"),
            Body::empty(),
        )
        .await;
        assert_eq!(bearer.status(), StatusCode::FORBIDDEN);
    }
    for selector in ["forged", &foreign_selector] {
        assert_action_html(
            form(
                &router,
                REVOKE,
                &current,
                &[("csrf", csrf), ("selector", selector)],
            )
            .await,
            StatusCode::NOT_FOUND,
            PATH,
            "Back to sessions",
        )
        .await;
    }

    let revoke = [("csrf", csrf), ("selector", selectors[0])];
    let invalidate = |store: Arc<dyn NexusStore>, mut row: nexus_server::db::Session, expires| async move {
        store.delete_session(&row.id).await.unwrap();
        if expires {
            row.expires_at = now;
            store.create_session(row, now).await.unwrap();
        }
    };
    for expires in [false, true] {
        invalidate(store.clone(), caller.clone(), expires).await;
        assert!(matches!(
            store
                .delete_other_session(&caller.principal_id, &caller.id, &first_row.id, now)
                .await,
            Err(StoreError::Unauthorized)
        ));
        assert!(matches!(
            store
                .delete_other_sessions(&caller.principal_id, &caller.id)
                .await,
            Err(StoreError::Unauthorized)
        ));
        for path in [REVOKE, REVOKE_OTHERS] {
            store.delete_session(&caller.id).await.unwrap();
            store.create_session(caller.clone(), now).await.unwrap();
            let invalidate = invalidate(store.clone(), caller.clone(), expires);
            let params = format!("csrf={csrf}&selector={}", selectors[0]);
            // The handler authenticates the browser before polling the form body.
            let body = Body::from_stream(futures_util::stream::once(async move {
                invalidate.await;
                Ok::<_, std::convert::Infallible>(params)
            }));
            let response = send(
                &router,
                request(Method::POST, path)
                    .header(header::COOKIE, &current)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded"),
                body,
            )
            .await;
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "{path}, expires={expires}"
            );
            for live in [first_row, second_row] {
                assert!(store.session(&live.id).await.unwrap().is_some());
            }
        }
    }
    store.delete_session(&caller.id).await.unwrap();
    store.create_session(caller.clone(), now).await.unwrap();
    store.create_session(expired.clone(), now).await.unwrap();
    assert_redirect(&form(&router, REVOKE, &current, &revoke).await, PATH);
    let (removed, remaining) = if first_row.id < second_row.id {
        (&first, &second)
    } else {
        (&second, &first)
    };
    assert_eq!(
        get(&router, PATH, Some(removed)).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        get(&router, PATH, Some(remaining)).await.status(),
        StatusCode::OK
    );
    assert_eq!(
        form(&router, REVOKE, &current, &revoke).await.status(),
        StatusCode::NOT_FOUND
    );
    assert_redirect(
        &form(&router, REVOKE_OTHERS, &current, &[("csrf", csrf)]).await,
        PATH,
    );
    assert_eq!(
        get(&router, PATH, Some(remaining)).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert!(store.session(&expired.id).await.unwrap().is_none());
    for cookie in [&current, &different_user, &different_user_peer] {
        assert_eq!(
            get(&router, PATH, Some(cookie)).await.status(),
            StatusCode::OK
        );
    }
    let page = text(get(&router, PATH, Some(&current)).await).await;
    assert_eq!(page.matches("<time ").count(), 1);
    assert!(!page.contains("Sign out other sessions"));
    server.abort();
}

async fn device_upload_token(oidc: &Mock) -> String {
    let client = reqwest::Client::new();
    let device: Value = client
        .post(format!("{}device", oidc.issuer))
        .form(&[
            ("client_id", "nexus-upload"),
            ("scope", "openid reviews:write"),
        ])
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let token: Value = client
        .post(format!("{}token", oidc.issuer))
        .form(&[
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("client_id", "nexus-upload"),
            ("device_code", device["device_code"].as_str().unwrap()),
        ])
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    token["access_token"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn first_device_flow_token_provisions_a_principal_without_browser_login() {
    let (oidc, server) = mock_oidc().await;
    let store = Arc::new(MemoryStore::default());
    let router = app(store.clone(), &oidc, false).await;
    let unscoped = oidc.jwt(|claims| claims["scope"] = json!("openid"));
    let response = whoami(&router, &unscoped).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(text(response).await, "authentication required");
    assert!(
        store
            .principal_by_subject(&oidc.issuer, "test-person")
            .await
            .unwrap()
            .is_none()
    );

    let response = whoami(&router, &device_upload_token(&oidc).await).await;
    assert_eq!(response.status(), StatusCode::OK);
    let actor: Value = serde_json::from_str(&text(response).await).unwrap();
    let principal = store
        .principal_by_subject(&oidc.issuer, "test-person")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(actor["principal_id"], principal.id);
    assert_eq!(actor["auth_kind"], "oidc");
    assert_eq!(oidc.device_polls.load(Ordering::Relaxed), 1);
    assert_eq!(oidc.exchange_count.load(Ordering::Relaxed), 0);
    server.abort();
}

#[tokio::test]
async fn oidc_pkce_jwks_csrf_and_offboarding() {
    let (oidc, server) = mock_oidc().await;
    let store = Arc::new(MemoryStore::default());
    let mut config = nexus_core::NexusConfig::default();
    config.auth.admin_subjects.push("alternate-reviewer".into());
    let nexus = app_with(store.clone(), &oidc, true, config, Default::default()).await;
    let jwt = oidc.jwt(|_| {});

    let (callback, binding) = begin(&nexus, &oidc).await;
    let (one, other) = tokio::join!(
        get(&nexus, &callback, Some(&binding)),
        get(&nexus, &callback, Some(&binding))
    );
    let (ok, replay) = if one.status() == 303 {
        (one, other)
    } else {
        (other, one)
    };
    assert_eq!(ok.status(), 303);
    assert_eq!(replay.status(), 401);
    assert_eq!(oidc.exchange_count.load(Ordering::Relaxed), 1);
    let cookie = ok.headers()[header::SET_COOKIE].to_str().unwrap();
    assert!(cookie.starts_with("__Host-nexus_session="));
    for flag in ["Secure", "HttpOnly", "Path=/", "SameSite=Lax"] {
        assert!(cookie.contains(flag));
    }
    assert!(!cookie.contains("Domain="));
    let cookie = cookie.split(';').next().unwrap().to_owned();
    assert_eq!(get(&nexus, "/admin", Some(&cookie)).await.status(), 200);
    assert_eq!(
        form(&nexus, "/admin/tokens", &cookie, &[("expiry_days", "1")])
            .await
            .status(),
        403
    );
    assert_eq!(
        form(&nexus, "/admin/tokens", &cookie, &[("csrf", "wrong")])
            .await
            .status(),
        403
    );
    let (unbound, binding2) = begin(&nexus, &oidc).await;
    assert_eq!(get(&nexus, &unbound, Some(&binding)).await.status(), 401);
    assert_redirect(&get(&nexus, &unbound, Some(&binding2)).await, "/");

    let valid = whoami(&nexus, &jwt).await;
    assert_eq!(valid.status(), 200);
    let actor: Value = serde_json::from_str(&text(valid).await).unwrap();
    let principal = actor["principal_id"].as_str().unwrap();
    assert_eq!(actor["auth_kind"], "oidc");
    for (key, value) in [
        ("typ", json!("Id")),
        ("typ", json!("Refresh")),
        ("aud", json!("nexus-web")),
        ("azp", json!("nexus-web")),
        ("azp", Value::Null),
        ("aud", Value::Null),
        ("iss", json!(oidc.issuer.trim_end_matches('/'))),
        ("exp", json!(now() - 1)),
        ("nbf", json!(now() + 60)),
        ("scope", json!("openid reviews:writer")),
        ("scope", Value::Null),
        ("cnf", json!({"jkt": "sender-constrained-token"})),
    ] {
        let wrong = oidc.jwt(|c| c[key] = value);
        assert_eq!(whoami(&nexus, &wrong).await.status(), 401, "{key}");
    }
    let wrong = oidc.jwt(|c| {
        c["aud"] = json!("another-client");
        c["azp"] = json!("another-client");
    });
    assert_eq!(whoami(&nexus, &wrong).await.status(), 401);
    let wrong_audience = oidc.jwt(|c| c["aud"] = json!(["other-service"]));
    assert_eq!(whoami(&nexus, &wrong_audience).await.status(), 401);
    let azp_only = oidc.jwt(|c| {
        c.as_object_mut().unwrap().remove("aud");
    });
    assert_eq!(whoami(&nexus, &azp_only).await.status(), 200);
    assert_eq!(
        whoami(&nexus, &oidc.jwt_for("rotated", |_| {}))
            .await
            .status(),
        200
    );
    assert_eq!(
        whoami(&nexus, &oidc.jwt_for("bogus-1", |_| {}))
            .await
            .status(),
        401
    );
    assert_eq!(
        whoami(&nexus, &oidc.jwt_for("bogus-2", |_| {}))
            .await
            .status(),
        401
    );
    assert_eq!(oidc.jwks_count.load(Ordering::Relaxed), 2);

    let dashboard = text(get(&nexus, "/admin", Some(&cookie)).await).await;
    let csrf = hidden(&dashboard, "name=\"csrf\" value=\"", '"');
    let minted = text(
        form(
            &nexus,
            "/admin/tokens",
            &cookie,
            &[("csrf", &csrf), ("expiry_days", "1")],
        )
        .await,
    )
    .await;
    let workload = hidden(&minted, "id=\"new-token\">", '<');
    assert_eq!(whoami(&nexus, &workload).await.status(), 200);
    let disable_path = format!("/admin/principals/{principal}/disable");
    assert_eq!(
        form(&nexus, &disable_path, &cookie, &[("csrf", &csrf)])
            .await
            .status(),
        400
    );
    oidc.alternate_reviewer.store(true, Ordering::Relaxed);
    let (other_admin, other_csrf) = session(&nexus, &oidc).await;
    assert_redirect(
        &form(
            &nexus,
            &disable_path,
            &other_admin,
            &[("csrf", &other_csrf)],
        )
        .await,
        "/admin",
    );
    assert_eq!(whoami(&nexus, &jwt).await.status(), 401);
    assert_eq!(whoami(&nexus, &workload).await.status(), 401);
    assert_redirect(
        &get(&nexus, "/admin", Some(&cookie)).await,
        "/auth/login?next=%2Fadmin",
    );
    server.abort();
}

#[tokio::test]
async fn upload_scope_disclosure_and_rendering() {
    let (oidc, server) = mock_oidc().await;
    let store = Arc::new(MemoryStore::default());
    let nexus = app(store.clone(), &oidc, false).await;
    let (callback, binding) = begin(&nexus, &oidc).await;
    let login = get(&nexus, &callback, Some(&binding)).await;
    assert_eq!(login.status(), 303);
    let cookie = login.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let csrf = hidden(
        &text(get(&nexus, "/admin/tokens", Some(cookie)).await).await,
        "name=\"csrf\" value=\"",
        '"',
    );
    let response = form(
        &nexus,
        "/admin/tokens",
        cookie,
        &[
            ("csrf", &csrf),
            ("allowlist", "000123"),
            ("track_scope", "reviews"),
            ("expiry_days", "30"),
        ],
    )
    .await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let workload = hidden(&text(response).await, "id=\"new-token\">", '<');
    let (token_id, secret) = workload
        .strip_prefix("nxs_")
        .unwrap()
        .split_once('_')
        .unwrap();
    let row = store.token(token_id).await.unwrap().unwrap();
    assert_eq!(row.digest, sha256(secret.as_bytes()));
    assert_eq!(row.subject_allowlist.unwrap(), ["000123"]);
    assert_eq!(row.track_scope.unwrap(), ["reviews"]);
    let mut other_feedback = sent_feedback(&"f".repeat(64));
    other_feedback["dandiset_id"] = json!("000999");
    assert_eq!(
        put(
            &nexus,
            "/api/v1/reviews/feedback/contact-1",
            &workload,
            &other_feedback
        )
        .await,
        403
    );
    let list = text(get(&nexus, "/admin/tokens", Some(cookie)).await).await;
    assert!(!list.contains(&workload));
    assert!(!list.contains(&row.digest));
    for (method, path) in [
        (Method::GET, "/admin"),
        (Method::POST, "/admin/tokens"),
        (Method::POST, "/auth/logout"),
    ] {
        let response = send(
            &nexus,
            request(method.clone(), path)
                .header(header::AUTHORIZATION, format!("Bearer {workload}"))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, cookie),
            if method == Method::POST {
                format!("csrf={csrf}")
            } else {
                String::new()
            },
        )
        .await;
        assert_eq!(response.status(), 403);
    }
    let metadata_path = "/api/v1/reviews/dandisets/000123";
    assert_eq!(
        put(
            &nexus,
            metadata_path,
            &workload,
            &metadata(json!({"nest":{"a":1},"old":true}))
        )
        .await,
        201
    );
    assert_eq!(
        put(
            &nexus,
            metadata_path,
            &workload,
            &metadata(json!({"nest":{"b":2}}))
        )
        .await,
        200
    );
    let merged = store
        .metadata(&REVIEWS, "000123", false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        merged["unique_metadata"],
        json!({"nest":{"a":1,"b":2},"old":true})
    );
    assert_eq!(
        merged["dandi_raw_metadata"],
        metadata(json!({}))["dandi_raw_metadata"]
    );
    assert_eq!(
        get(&nexus, "/reviews/dandisets/000123", None)
            .await
            .status(),
        404
    );

    let mut review = review_fixture("000123");
    let mut unverified = review.doc["findings"][0].clone();
    unverified["id"] = json!("f02");
    unverified["human_verified"] = json!(false);
    unverified["metric"] = json!("quality_labels");
    unverified["n_units"] = json!(10);
    unverified["scope"] = json!("unit");
    unverified["asset_id"] = json!("asset-one");
    unverified["unit_ids"] = json!([3, "cluster-seven"]);
    unverified["unit_id_namespace"] = json!("nwb_unit_id");
    review.doc["findings"]
        .as_array_mut()
        .unwrap()
        .push(unverified);
    let rid = id(&review.doc);
    let review_api = format!("/api/v1/reviews/reviews/{rid}");
    let review_page = format!("/reviews/reviews/{rid}");
    let wire_review = wire("review", &review);
    let other = review_fixture("000999");
    assert_eq!(
        put(
            &nexus,
            &format!("/api/v1/reviews/reviews/{}", id(&other.doc)),
            &workload,
            &wire("review", &other)
        )
        .await,
        403
    );
    assert_eq!(put(&nexus, &review_api, &workload, &wire_review).await, 201);
    assert_eq!(put(&nexus, &review_api, &workload, &wire_review).await, 200);
    let mut broken = wire_review.clone();
    broken["files"]["report.md"] = json!(STANDARD.encode("incorrect bytes"));
    assert_eq!(put(&nexus, &review_api, &workload, &broken).await, 409);
    assert_eq!(
        put(
            &nexus,
            &format!("/api/v1/reviews/reviews/{}", "4".repeat(64)),
            &workload,
            &wire_review
        )
        .await,
        409
    );
    let mut big = wire_review.clone();
    big["files"]["report.md"] = json!(STANDARD.encode(vec![0_u8; FILE_LIMIT + 1]));
    assert_eq!(put(&nexus, &review_api, &workload, &big).await, 413);
    for change in [0, 1, 2, 3, 4, 5] {
        let mut bad = wire_review.clone();
        match change {
            0 => {
                bad["review"]["assets"][0]["good_before"] = json!(20);
            }
            1 => {
                bad["review"]["dandiset"]["version"] = json!("draft");
                bad["review"]["dandiset"]["draft_modified"] = json!("2026-10-04T20:00:01Z");
            }
            2 => {
                bad["files"]["../bad"] = json!("AA==");
            }
            3 => {
                bad["review"]["assets"][0]["duration_s"] = json!(120.0);
            }
            4 => {
                bad["review"]["findings"][0]["code"] = json!("unknown");
            }
            _ => {
                bad["review"]["assets"][0]["units_before"] = json!(9223372036854775808u64);
            }
        }
        assert_eq!(
            put(&nexus, &review_api, &workload, &bad).await,
            400,
            "case {change}"
        );
    }
    let artifact = format!(
        "/reviews/artifacts/{}",
        sha256(&review.files["artifacts/report.html"])
    );
    let unpublished = get(&nexus, &review_page, None).await;
    assert_eq!(unpublished.status(), 404);
    assert_strict_html(&unpublished);
    assert!(!text(unpublished).await.contains(&rid));
    assert_eq!(get(&nexus, &artifact, None).await.status(), 404);
    assert_eq!(get(&nexus, &artifact, Some(cookie)).await.status(), 200);
    let bearer_and_cookie = send(
        &nexus,
        request(Method::GET, &review_page)
            .header(header::AUTHORIZATION, format!("Bearer {workload}"))
            .header(header::COOKIE, cookie),
        Body::empty(),
    )
    .await;
    assert_eq!(bearer_and_cookie.status(), 404);
    for path in [
        "/",
        "/method",
        "/reviews",
        "/audits",
        "/admin",
        "/admin/tokens",
        "/auth/logout",
    ] {
        let response = get(&nexus, path, Some(cookie)).await;
        assert_strict_html(&response);
        let html = text(response).await;
        assert!(html.contains("href=\"/auth/logout\""), "{path}");
        assert!(!html.contains("href=\"/auth/login\""), "{path}");
        assert!(html.contains("href=\"/admin\""), "{path}");
    }
    let dashboard = text(get(&nexus, "/admin", Some(cookie)).await).await;
    assert!(dashboard.contains("0.261001.1234 · 2026-10-04 · Private"));
    assert!(dashboard.contains(&format!("<code class=\"hash\">{rid}</code>")));
    let preview = text(get(&nexus, &review_page, Some(cookie)).await).await;
    assert!(preview.contains("Private preview"));
    assert!(preview.contains("content=\"noindex, nofollow\""));
    assert!(!preview.contains("property=\"og:title\""));
    assert!(!preview.contains("<script>"));
    assert!(!preview.contains("href=\"javascript:"));
    oidc.ordinary_browser.store(true, Ordering::Relaxed);
    let ordinary = login_cookie(&nexus, &oidc).await;
    let html = text(get(&nexus, "/reviews", Some(&ordinary)).await).await;
    assert!(html.contains("href=\"/auth/logout\""));
    assert!(!html.contains("href=\"/auth/login\""));
    assert!(!html.contains("href=\"/admin\""));
    assert_eq!(get(&nexus, "/admin", Some(&ordinary)).await.status(), 403);
    assert_eq!(
        form(&nexus, "/auth/logout", &ordinary, &[("csrf", "wrong")])
            .await
            .status(),
        403
    );
    assert_eq!(
        get(&nexus, &review_page, Some(&ordinary)).await.status(),
        404
    );
    assert_eq!(get(&nexus, &artifact, Some(&ordinary)).await.status(), 404);
    let state = format!("/admin/reviews/reviews/{rid}/state");
    assert_eq!(
        form(
            &nexus,
            &state,
            cookie,
            &[("csrf", &csrf), ("action", "publish")]
        )
        .await
        .status(),
        409
    );
    assert_eq!(
        form(&nexus, &state, cookie, &[("action", "accept")])
            .await
            .status(),
        403
    );
    assert_eq!(
        form(
            &nexus,
            &state,
            cookie,
            &[("csrf", &csrf), ("action", "accept")]
        )
        .await
        .status(),
        303
    );
    assert_eq!(
        form(
            &nexus,
            &state,
            cookie,
            &[
                ("csrf", &csrf),
                ("action", "publish"),
                ("dandiset_meta_sha256", &id(&merged))
            ]
        )
        .await
        .status(),
        303
    );
    let response = get(&nexus, &review_page, None).await;
    assert_eq!(response.status(), 200);
    assert_strict_html(&response);
    let html = text(response).await;
    for label in [
        "Published does not mean human-verified",
        "1 of 2 findings human-verified",
        "Not human verified",
        "All assets in the archive",
        "spike_times",
        "https://dandiarchive.org/dandiset/000123/0.261001.1234",
        "artifacts/report.html</a>",
        "artifacts/report.html · quality_labels · 10 units assessed</a>",
        "Evidence location: <code>#evidence</code>",
        "<dt>Asset ID</dt><dd>asset-one</dd>",
        "<dt>Unit IDs</dt><dd>[3,",
        "cluster-seven",
        "<dt>Unit ID namespace</dt><dd>nwb_unit_id</dd>",
    ] {
        assert!(html.contains(label), "{label}");
    }
    let dataset = text(get(&nexus, "/reviews/dandisets/000123", None).await).await;
    assert!(dataset.contains("0.261001.1234 · 2026-10-04 · Published"));
    assert!(dataset.contains("Dandiset ID"));
    let tracker = text(get(&nexus, "/reviews", None).await).await;
    assert!(tracker.contains("Published does not mean human-verified"));
    assert!(tracker.contains("1 of 2 findings human-verified"));
    assert!(tracker.contains("All assets in the archive"));
    assert!(tracker.contains("spike_times"));
    let download = get(&nexus, &artifact, None).await;
    assert_eq!(download.status(), 200);
    assert_eq!(
        download.headers()[header::CONTENT_DISPOSITION],
        "attachment; filename=\"reviews_report.html\""
    );
    assert_eq!(
        download.headers()[header::CONTENT_SECURITY_POLICY],
        "sandbox; default-src 'none'"
    );
    assert_eq!(
        download.headers()[header::X_CONTENT_TYPE_OPTIONS],
        "nosniff"
    );
    assert_ne!(download.headers()[header::CONTENT_TYPE], "text/html");
    let metrics: Value =
        serde_json::from_str(&text(get(&nexus, "/reviews/data/impact.json", None).await).await)
            .unwrap();
    assert_eq!(metrics["pct_good_rp_contaminated"].as_f64(), Some(20.0));
    assert_eq!(metrics["pct_good_rp_screened"].as_f64(), Some(7.0));
    assert_eq!(metrics["good_before_with_rp_contaminated"], 10);
    assert_eq!(metrics["good_before_with_rp_screened"], 100);
    assert!(
        text(get(&nexus, "/reviews/data/results.tsv", None).await)
            .await
            .contains("one.nwb")
    );
    assert_eq!(
        get(&nexus, "/reviews/schema/review-1.json", None)
            .await
            .headers()[header::CONTENT_TYPE],
        "application/schema+json"
    );

    let audit = audit_fixture();
    let pid = id(&audit.doc);
    let p_api = format!("/api/v1/audits/bundles/{pid}");
    let p_page = format!("/audits/bundles/{pid}");
    let wire_p = wire("manifest", &audit);
    assert_eq!(put(&nexus, &p_api, &workload, &wire_p).await, 403);
    let jwt = oidc.jwt(|_| {});
    assert_eq!(put(&nexus, &p_api, &jwt, &wire_p).await, 201);
    assert_eq!(put(&nexus, &p_api, &jwt, &wire_p).await, 200);
    assert_eq!(get(&nexus, &p_page, None).await.status(), 404);
    let private_audit = get(&nexus, &p_page, Some(cookie)).await;
    assert_eq!(private_audit.status(), 200);
    let private_audit = text(private_audit).await;
    assert!(private_audit.contains("Moderation: <span class=\"tag\">pending</span>"));
    assert!(private_audit.contains("href=\"/admin/audits\">Back to reviewer console</a>"));
    assert_eq!(
        form(
            &nexus,
            &format!("/admin/audits/bundles/{pid}/publish"),
            cookie,
            &[("csrf", &csrf), ("action", "publish")]
        )
        .await
        .status(),
        303
    );
    assert!(
        text(get(&nexus, "/audits", None).await)
            .await
            .contains("Audit fixture")
    );
    let public_audit = text(get(&nexus, &p_page, None).await).await;
    assert!(public_audit.contains("Audit summary"));
    assert!(!public_audit.contains("Reviewer status"));
    assert_eq!(
        form(
            &nexus,
            &state,
            cookie,
            &[("csrf", &csrf), ("action", "unpublish")]
        )
        .await
        .status(),
        303
    );
    assert_eq!(get(&nexus, &artifact, None).await.status(), 404);

    let invalid_id = "a".repeat(32);
    store
        .create_token(
            Credential::principal(&row.principal_id),
            Token {
                id: invalid_id.clone(),
                digest: row.digest,
                scopes: row.scopes,
                subject_allowlist: None,
                track_scope: None,
                principal_id: row.principal_id.clone(),
                expires_at: Some(now() - 1),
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
    assert_eq!(
        whoami(&nexus, &format!("nxs_{invalid_id}_{secret}"))
            .await
            .status(),
        401
    );
    assert_eq!(
        form(
            &nexus,
            &format!("/admin/tokens/{token_id}/revoke"),
            cookie,
            &[("csrf", &csrf)]
        )
        .await
        .status(),
        303
    );
    assert_eq!(whoami(&nexus, &workload).await.status(), 401);
    assert_eq!(oidc.device_polls.load(Ordering::Relaxed), 0);
    server.abort();
}

fn sent_feedback(rid: &str) -> Value {
    let subject =
        json!({"review_ids":[rid],"quoted_finding_ids":[{"review_id":rid,"finding_id":"f01"}]});
    json!({"schema_version":"1","feedback_id":"contact-1","dandiset_id":"000123",
        "review_ids":subject["review_ids"],"quoted_finding_ids":subject["quoted_finding_ids"],"channel":"email","recipient":"private@example.test",
        "status":"sent","first_notified_at":"2026-01-01T00:00:00Z","publish_eligible_at":"2026-01-31T00:00:00Z",
        "events":[{"at":"2026-01-01T00:00:00Z","status":"sent","actor":"reviewer","subject":subject,
            "channel":"email","recipient":"private@example.test"}]})
}

#[tokio::test]
async fn committed_feedback_is_not_offered_for_retry_after_projection_failure() {
    let (oidc, server) = mock_oidc().await;
    let store = Arc::new(feedback_projection::FeedbackProjectionStore::default());
    let sorrel = track("sorrel", nexus_core::TrackKind::Dandi, true);
    let router = app_with(
        store.clone(),
        &oidc,
        false,
        nexus_core::NexusConfig {
            tracks: vec![sorrel.clone()],
            ..Default::default()
        },
        nexus_server::web::RateLimit::default(),
    )
    .await;
    let (cookie, csrf) = session(&router, &oidc).await;
    let principal = store
        .principal_by_subject(&oidc.issuer, "test-person")
        .await
        .unwrap()
        .unwrap();
    let review = review_fixture("000123");
    let rid = id(&review.doc);
    store
        .put(
            Credential::principal(&principal.id),
            &sorrel,
            Package::Review(ReviewBundle::validate(&rid, review).unwrap()),
        )
        .await
        .unwrap();
    let record = sent_feedback(&rid).to_string();
    let response = form(
        &router,
        "/admin/sorrel/feedback",
        &cookie,
        &[
            ("csrf", &csrf),
            ("record", &record),
            ("return_to", "/admin/sorrel?state=pending&q=example"),
        ],
    )
    .await;
    let page = assert_action_html(
        response,
        StatusCode::CONFLICT,
        "/admin/sorrel?state=pending&#38;q=example",
        "Back to reviewer console",
    )
    .await;
    assert!(page.contains("Feedback was saved, but live track projection failed."));
    for marker in ["<textarea", "<form", "contact-1", "private@example.test"] {
        assert!(!page.contains(marker), "error page exposed {marker}");
    }

    let response = get(&router, "/admin/sorrel", Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let console = text(response).await;
    assert!(console.contains("<strong>sorrel/contact-1 · "));
    assert!(console.contains("private@example.test"));
    server.abort();
}

#[tokio::test]
async fn admin_track_sections_redirects_filters_and_feedback() {
    admin_track_governance(Arc::new(MemoryStore::default())).await;
}

async fn admin_track_governance(store: Arc<dyn NexusStore>) {
    use nexus_core::{NexusConfig, TrackKind, config::ShipTarget};
    use nexus_server::live::{Development, LiveValue};

    let (oidc, server) = mock_oidc().await;
    let sorrel = track("sorrel", TrackKind::Dandi, true);
    let audits = track("audits", TrackKind::Audit, false);
    let router = app_with(
        store.clone(),
        &oidc,
        false,
        NexusConfig {
            tracks: vec![
                sorrel.clone(),
                track("subjects", TrackKind::SubjectReview, false),
                audits.clone(),
                track("live", TrackKind::LiveFeed, false),
                track("other-live", TrackKind::LiveFeed, false),
            ],
            ship_targets: [
                ("peer-test", "live"),
                ("peer-other", "other-live"),
                ("peer-sorrel", "sorrel"),
            ]
            .map(|(id, track)| ShipTarget {
                id: id.into(),
                remote_url: "https://peer.example.test".into(),
                token_file: "/unused".into(),
                tracks: vec![track.into()],
                target_track: None,
                target_track_prefix: None,
                include_live_values: true,
                include_developments: true,
                poll_interval_secs: 30,
                max_batch_size: 10,
            })
            .into(),
            ..Default::default()
        },
        Default::default(),
    )
    .await;
    let (cookie, csrf) = session(&router, &oidc).await;
    let principal = store
        .principal_by_subject(&oidc.issuer, "test-person")
        .await
        .unwrap()
        .unwrap();
    let actor = Credential::principal(&principal.id);

    let older = review_fixture("000123");
    let older_id = id(&older.doc);
    let mut newer = review_fixture("000124");
    newer.doc["created_at"] = json!("2026-10-05T00:00:00Z");
    // Order the hashes oppositely to the creation dates.
    let newer_id = (0..256)
        .find_map(|variant| {
            newer.doc["unique_metadata"] = json!({"variant": variant});
            let hash = id(&newer.doc);
            (hash > older_id).then_some(hash)
        })
        .unwrap();
    for (rid, upload) in [(&older_id, older), (&newer_id, newer)] {
        store
            .put(
                actor,
                &sorrel,
                Package::Review(ReviewBundle::validate(rid, upload).unwrap()),
            )
            .await
            .unwrap();
    }
    let audit = audit_fixture();
    let audit_id = id(&audit.doc);
    store
        .put(
            actor,
            &audits,
            Package::Audit(
                AuditBundle::validate_for_track(&audits.audit_spec().unwrap(), &audit_id, audit)
                    .unwrap(),
            ),
        )
        .await
        .unwrap();

    let moderate = format!("/admin/sorrel/reviews/{older_id}/state");
    let response = form(
        &router,
        &moderate,
        &cookie,
        &[
            ("csrf", &csrf),
            ("action", "publish"),
            ("dandiset_meta_sha256", "bad"),
            ("return_to", "/admin/%2e%2e/sorrel"),
        ],
    )
    .await;
    let page = assert_action_html(
        response,
        StatusCode::BAD_REQUEST,
        "/admin",
        "Back to reviewer console",
    )
    .await;
    assert!(page.contains("invalid metadata digest"));
    for (return_to, target) in [
        ("/admin/sorrel", "/admin/sorrel"),
        ("/admin/sorrel?state=pending", "/admin/sorrel?state=pending"),
        ("https://other.example/admin", "/admin"),
        ("//other.example/admin", "/admin"),
        ("/sorrel", "/admin"),
        ("/administer", "/admin"),
        ("/admin/principals/disable", "/admin"),
        ("/admin/%2e%2e/sorrel", "/admin"),
    ] {
        assert_redirect(
            &form(
                &router,
                &moderate,
                &cookie,
                &[
                    ("csrf", &csrf),
                    ("action", "accept"),
                    ("return_to", return_to),
                ],
            )
            .await,
            target,
        );
    }
    assert_redirect(
        &form(
            &router,
            &format!("/admin/audits/bundles/{audit_id}/publish"),
            &cookie,
            &[
                ("csrf", &csrf),
                ("action", "publish"),
                ("return_to", "/admin/audits"),
            ],
        )
        .await,
        "/admin/audits",
    );

    let mut feedback = sent_feedback(&older_id);
    let checked_at = now();
    let date = |days| {
        chrono::DateTime::from_timestamp(checked_at + days * 86_400, 0)
            .unwrap()
            .to_rfc3339()
    };
    let sent = date(-1_i64);
    feedback["first_notified_at"] = json!(sent);
    feedback["publish_eligible_at"] = json!(date(29_i64));
    feedback["events"][0]["at"] = json!(sent);
    assert_redirect(
        &form(
            &router,
            "/admin/sorrel/feedback",
            &cookie,
            &[
                ("csrf", &csrf),
                ("record", &feedback.to_string()),
                ("return_to", "/admin/sorrel"),
            ],
        )
        .await,
        "/admin/sorrel",
    );

    let payload = "\n</textarea><script>retry-only</script>";
    let mut bad_timeline = feedback.clone();
    bad_timeline["publish_eligible_at"] = json!(date(28));
    let bad_timeline = serde_json::to_string_pretty(&bad_timeline).unwrap();
    let feedback_form = "/admin/sorrel/feedback";
    let return_to = "/admin/sorrel?state=accepted&q=private";
    let escaped_return = "/admin/sorrel?state=accepted&#38;q=private";
    for (record, message) in [
        (payload, "expected JSON value"),
        (
            &bad_timeline,
            "feedback timestamp disagrees with event history",
        ),
    ] {
        let response = form(
            &router,
            feedback_form,
            &cookie,
            &[
                ("csrf", &csrf),
                ("record", record),
                ("return_to", return_to),
            ],
        )
        .await;
        let html = assert_action_html(
            response,
            StatusCode::BAD_REQUEST,
            escaped_return,
            "Back to reviewer console",
        )
        .await;
        assert!(html.contains(message));
        assert!(html.contains(&format!("name=\"csrf\" value=\"{csrf}\"")));
        assert!(html.contains(&format!("name=\"return_to\" value=\"{escaped_return}\"")));
        let textarea = html
            .split_once("name=\"record\"")
            .unwrap()
            .1
            .split_once(">\n")
            .unwrap()
            .1
            .split_once("</textarea>")
            .unwrap()
            .0;
        let decoded = textarea
            .replace("&#60;", "<")
            .replace("&#62;", ">")
            .replace("&#34;", "\"");
        assert_eq!(decoded, record);
        assert!(!html.contains("<script>"));
    }
    let too_large = "x".repeat(nexus_core::json::MAX_MANIFEST_BYTES + 1);
    let response = form(
        &router,
        feedback_form,
        &cookie,
        &[
            ("csrf", &csrf),
            ("record", &too_large),
            ("return_to", "//other.example/admin"),
        ],
    )
    .await;
    let html = assert_action_html(
        response,
        StatusCode::PAYLOAD_TOO_LARGE,
        "/admin",
        "Back to reviewer console",
    )
    .await;
    assert!(html.contains(&too_large));
    drop(html);
    drop(too_large);
    for (path, session_cookie, csrf, status) in [
        (feedback_form, "", csrf.as_str(), StatusCode::UNAUTHORIZED),
        (
            feedback_form,
            cookie.as_str(),
            "wrong",
            StatusCode::FORBIDDEN,
        ),
        (
            "/admin/subjects/feedback",
            cookie.as_str(),
            csrf.as_str(),
            StatusCode::NOT_FOUND,
        ),
        (
            "/admin/missing/feedback",
            cookie.as_str(),
            csrf.as_str(),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let response = form(
            &router,
            path,
            session_cookie,
            &[("csrf", csrf), ("record", payload)],
        )
        .await;
        assert_eq!(response.status(), status);
        let html = text(response).await;
        assert!(!html.contains("retry-only"));
        assert!(!html.contains("name=\"record\""));
        if status == StatusCode::UNAUTHORIZED {
            assert!(html.contains("href=\"/auth/login\""));
        }
    }

    let feedback_path = "/api/v1/sorrel/feedback/contact-1";
    for path in [feedback_path, "/api/v1/sorrel/feedback/missing"] {
        assert_eq!(get(&router, path, None).await.status(), 401);
    }
    assert_eq!(
        get(&router, "/api/v1/sorrel/feedback/missing", Some(&cookie))
            .await
            .status(),
        404
    );
    let response = get(&router, feedback_path, Some(&cookie)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        serde_json::from_str::<Value>(&text(response).await).unwrap(),
        feedback
    );
    oidc.ordinary_browser.store(true, Ordering::Relaxed);
    let ordinary = login_cookie(&router, &oidc).await;
    assert_eq!(
        get(&router, feedback_path, Some(&ordinary)).await.status(),
        403
    );
    let mut bearers = vec![device_upload_token(&oidc).await];
    oidc.alternate_uploader.store(true, Ordering::Relaxed);
    bearers.push(device_upload_token(&oidc).await);
    let first: Value =
        serde_json::from_str(&text(whoami(&router, &bearers[0]).await).await).unwrap();
    let second: Value =
        serde_json::from_str(&text(whoami(&router, &bearers[1]).await).await).unwrap();
    assert_eq!(first["auth_kind"], "oidc");
    assert_eq!(second["auth_kind"], "oidc");
    assert_ne!(first["principal_id"], second["principal_id"]);
    for (allowlist, track_scope) in [("000124", "sorrel"), ("000123", "audits")] {
        let response = form(
            &router,
            "/admin/tokens",
            &cookie,
            &[
                ("csrf", &csrf),
                ("allowlist", allowlist),
                ("track_scope", track_scope),
            ],
        )
        .await;
        assert_eq!(response.status(), 200);
        bearers.push(hidden(&text(response).await, "id=\"new-token\">", '<'));
    }
    for bearer in bearers {
        for path in [feedback_path, "/api/v1/sorrel/feedback/missing"] {
            let response = send(
                &router,
                request(Method::GET, path)
                    .header(header::AUTHORIZATION, format!("Bearer {bearer}")),
                Body::empty(),
            )
            .await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }
    }

    let all = text(get(&router, "/admin", Some(&cookie)).await).await;
    for marker in [
        "<h2>Reviews</h2>",
        "<h2>Audit bundles</h2>",
        "<h2>Disclosure queue</h2>",
        "<h2>Live Feeds</h2>",
        "href=\"/admin\" aria-current=\"page\">All tracks",
    ] {
        assert!(all.contains(marker), "{marker}");
    }
    let review = text(get(&router, "/admin/sorrel", Some(&cookie)).await).await;
    for marker in [
        "<h2>Reviews</h2>",
        "<h2>Disclosure queue</h2>",
        "<h2>Peer Shipping status</h2>",
        ">peer-sorrel</th><td>Never</td>",
        "href=\"/admin/sorrel\" aria-current=\"page\"",
        "value=\"/admin/sorrel\"",
        "Active disclosure hold",
        "override_hold",
        "<summary>Current JSON</summary>",
        "private@example.test",
    ] {
        assert!(review.contains(marker), "{marker}");
    }
    for excluded in [
        "<h2>Audit bundles</h2>",
        "<h2>Live Feeds</h2>",
        "<h2>Live Values</h2>",
        ">peer-test<",
        ">peer-other<",
    ] {
        assert!(!review.contains(excluded), "{excluded}");
    }
    assert!(review.find(&newer_id).unwrap() < review.find(&older_id).unwrap());
    let pending = text(get(&router, "/admin/sorrel?state=pending", Some(&cookie)).await).await;
    assert!(pending.contains(&newer_id));
    assert!(!pending.contains(&format!("href=\"/sorrel/reviews/{older_id}\"")));
    assert!(!pending.contains("name=\"override_hold\""));
    let nav = text(
        get(
            &router,
            "/admin/sorrel?state=pending&q=+PrIvAtE+&reviews_page=2",
            Some(&cookie),
        )
        .await,
    )
    .await;
    for url in [
        "/admin?state=pending&#38;q=PrIvAtE",
        "/admin/sorrel?state=pending&#38;q=PrIvAtE",
        "/admin/subjects?state=pending&#38;q=PrIvAtE",
        "/admin/audits?state=pending&#38;q=PrIvAtE",
        "/admin/sorrel?state=accepted&#38;q=PrIvAtE",
        "/admin/live?q=PrIvAtE",
    ] {
        assert!(nav.contains(&format!("href=\"{url}\"")), "{url}");
    }
    assert!(nav.contains("href=\"/admin/sorrel?state=pending\">Clear"));
    for query in [
        "state=pending&state=accepted",
        "q=a&q=b",
        "audits_page=-1",
        "reviews_page=1&reviews_page=2",
    ] {
        assert_eq!(
            get(&router, &format!("/admin?{query}"), Some(&cookie))
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
    let detail = text(
        get(
            &router,
            &format!("/sorrel/reviews/{older_id}"),
            Some(&cookie),
        )
        .await,
    )
    .await;
    assert!(detail.contains("Moderation: <span class=\"tag\">accepted</span>"));
    assert!(detail.contains("href=\"/admin/sorrel\">Back to reviewer console"));
    let response = form(
        &router,
        &moderate,
        &cookie,
        &[
            ("csrf", &csrf),
            ("action", "publish"),
            ("return_to", return_to),
        ],
    )
    .await;
    let html = assert_action_html(
        response,
        StatusCode::CONFLICT,
        escaped_return,
        "Back to reviewer console",
    )
    .await;
    assert!(html.contains("content or state conflict"));
    assert_redirect(
        &form(
            &router,
            &moderate,
            &cookie,
            &[
                ("csrf", &csrf),
                ("action", "publish"),
                ("override_hold", "true"),
                ("override_reason", "Documented exception"),
                ("return_to", "/admin/sorrel?state=published"),
            ],
        )
        .await,
        "/admin/sorrel?state=published",
    );
    let mut conflicting = feedback.clone();
    conflicting["feedback_id"] = json!("active-hold-after-publication");
    let record = serde_json::to_string_pretty(&conflicting).unwrap();
    let response = form(
        &router,
        feedback_form,
        &cookie,
        &[
            ("csrf", &csrf),
            ("record", &record),
            ("return_to", return_to),
        ],
    )
    .await;
    let html = assert_action_html(
        response,
        StatusCode::CONFLICT,
        escaped_return,
        "Back to reviewer console",
    )
    .await;
    assert!(html.contains(&record.replace('"', "&#34;")));
    let audit = text(get(&router, "/admin/audits?state=published", Some(&cookie)).await).await;
    assert!(audit.contains("<h2>Audit bundles</h2>"));
    assert!(audit.contains(&audit_id));
    assert!(!audit.contains("<h2>Reviews</h2>"));
    assert!(!audit.contains("<h2>Disclosure queue</h2>"));
    assert!(!audit.contains("<h2>Live Values</h2>"));

    let live = store.live().unwrap();
    let mut values = Vec::<LiveValue>::new();
    let mut developments = Vec::<Development>::new();
    for (key, title, public) in [
        ("public-count", "Public development", true),
        ("private-count", "Private development", false),
    ] {
        values.push(serde_json::from_value(json!({
            "track":"live","source_origin":"http://127.0.0.1:8780",
            "observed_at":"2026-10-06T00:00:00Z","hop_count":0,"key":key,"value":11,
            "value_type":"number","as_of":"2026-10-06T00:00:00Z","revision":"1","is_public":public,
        })).unwrap());
        developments.push(
            serde_json::from_value(json!({
                "seq":0,"track":"live","source_origin":"http://127.0.0.1:8780","hop_count":0,
                "id":key,"kind":"release","title":title,"summary":"Reviewable update",
                "canonical_url":"https://example.test/release","occurred_at":"2026-10-06T00:00:00Z",
                "is_public":public,
            }))
            .unwrap(),
        );
    }
    live.write("live", actor, values, developments, false)
        .await
        .unwrap();
    let mut peer = live.ship_state("peer-test").await.unwrap();
    peer.last_acked_seq = 19;
    peer.last_shipped_at = Some("2026-10-06T00:00:00Z".parse().unwrap());
    peer.consecutive_failures = 3;
    peer.last_error = Some("Remote unavailable".into());
    live.save_ship_state(peer).await.unwrap();
    let mut retired = live.ship_state("peer-retired").await.unwrap();
    retired.last_acked_seq = 7;
    live.save_ship_state(retired).await.unwrap();
    let page = get(&router, "/admin/live?state=pending", Some(&cookie)).await;
    assert_strict_html(&page);
    let live_page = text(page).await;
    assert!(!live_page.contains("name=\"state\""));
    assert!(!live_page.contains("href=\"/admin?state=pending\""));
    assert!(!live_page.contains("href=\"/admin/sorrel?state=pending\""));
    assert!(live_page.contains("name=\"return_to\" value=\"/admin/live\""));
    assert_eq!(
        get(&router, "/admin/live?state=bogus", Some(&cookie))
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    for marker in [
        "<h2>Live Values</h2>",
        "<h2>Recent Developments</h2>",
        "<h2>Peer Shipping status</h2>",
        "public-count",
        "private-count",
        "Public development",
        "Private development",
        "peer-test",
        "<td>19</td><td>3</td>",
        "Remote unavailable",
    ] {
        assert!(live_page.contains(marker), "{marker}");
    }
    for excluded in [
        "<h2>Reviews</h2>",
        "<h2>Audit bundles</h2>",
        "<h2>Disclosure queue</h2>",
        ">peer-other<",
        ">peer-sorrel<",
        ">peer-retired<",
    ] {
        assert!(!live_page.contains(excluded), "{excluded}");
    }
    let other = text(get(&router, "/admin/other-live", Some(&cookie)).await).await;
    assert!(other.contains(">peer-other</th><td>Never</td>"));
    assert!(!other.contains(">peer-test<"));
    assert!(!other.contains(">peer-sorrel<"));
    let all = text(get(&router, "/admin", Some(&cookie)).await).await;
    assert!(all.contains(">peer-test<"));
    assert!(all.contains(">peer-other</th><td>Never</td>"));
    assert!(all.contains(">peer-sorrel</th><td>Never</td>"));
    assert!(!all.contains(">peer-retired<"));
    assert!(
        !text(get(&router, "/api/public/v1/values", None).await)
            .await
            .contains("private-count")
    );
    assert!(
        !text(get(&router, "/api/public/v1/developments", None).await)
            .await
            .contains("Private development")
    );
    server.abort();
}

#[tokio::test]
async fn admin_review_and_audit_pagination_keeps_cursors_independent() {
    admin_entry_pagination(Arc::new(MemoryStore::default())).await;
}

async fn admin_entry_pagination(store: Arc<dyn NexusStore>) {
    use nexus_core::{NexusConfig, TrackKind};
    let (oidc, server) = mock_oidc().await;
    let reviews = track("reviews", TrackKind::Dandi, true);
    let audits = track("page-audits", TrackKind::Audit, false);
    let router = app_with(
        store.clone(),
        &oidc,
        false,
        NexusConfig {
            tracks: vec![reviews.clone(), audits.clone()],
            ..Default::default()
        },
        Default::default(),
    )
    .await;
    let cookie = login_cookie(&router, &oidc).await;
    let principal = store
        .principal_by_subject(&oidc.issuer, "test-person")
        .await
        .unwrap()
        .unwrap();
    let actor = Credential::principal(&principal.id);
    let spec = audits.audit_spec().unwrap();
    let mut review_ids = Vec::new();
    let mut audit_ids = Vec::new();
    for index in 0..51 {
        let subject = format!("{:06}", 100 + index);
        let review = review_fixture(&subject);
        let rid = id(&review.doc);
        store
            .put(
                actor,
                &reviews,
                Package::Review(ReviewBundle::validate(&rid, review).unwrap()),
            )
            .await
            .unwrap();
        review_ids.push((rid, subject));
        let mut audit = audit_fixture();
        audit.doc["title"] = if index == 0 {
            json!("Private STRAẞE 50%_ ΟΣ")
        } else {
            json!(format!("Private audit {index}"))
        };
        let aid = match index {
            0 => {
                audit.doc["created_at"] = json!("2026-10-04T22:00:03+01:00");
                id(&audit.doc)
            }
            1 => {
                audit.doc["created_at"] = json!("2026-10-04T21:00:02Z");
                // Force ID order to disagree with UTC time order.
                (0..256)
                    .find_map(|variant| {
                        audit.doc["unique_metadata"] = json!({"variant": variant});
                        let hash = id(&audit.doc);
                        (hash < audit_ids[0]).then_some(hash)
                    })
                    .unwrap()
            }
            _ => id(&audit.doc),
        };
        if index == 0 {
            store
                .put(
                    actor,
                    &track("another-audit", TrackKind::Audit, false),
                    Package::Audit(
                        AuditBundle::validate_for_track(&spec, &aid, audit.clone()).unwrap(),
                    ),
                )
                .await
                .unwrap();
        }
        store
            .put(
                actor,
                &audits,
                Package::Audit(AuditBundle::validate_for_track(&spec, &aid, audit).unwrap()),
            )
            .await
            .unwrap();
        audit_ids.push(aid);
    }
    review_ids.sort_unstable();
    audit_ids[2..].sort_unstable();
    let mut hold = sent_feedback(&review_ids[50].0);
    hold["dandiset_id"] = json!(review_ids[50].1);
    hold["status"] = json!("drafted");
    hold["events"][0]["status"] = json!("drafted");
    hold.as_object_mut().unwrap().remove("first_notified_at");
    hold.as_object_mut().unwrap().remove("publish_eligible_at");
    let (record, timers) = FeedbackRecord::validate(&hold, now()).unwrap();
    store
        .put_feedback(actor, &reviews, record, timers, hold)
        .await
        .unwrap();
    let mut revision = metadata(json!({}));
    revision["dandiset_id"] = json!(review_ids[50].1);
    revision["name"] = json!("Second-page metadata");
    store
        .put_metadata(
            actor,
            &reviews,
            DandisetMetadata::validate(&review_ids[50].1, revision).unwrap(),
        )
        .await
        .unwrap();
    let filters = "/admin?state=pending&q=PRIVATE";
    let first = text(get(&router, filters, Some(&cookie)).await).await;
    assert!(first.contains("aria-label=\"Review pages\""));
    assert!(first.contains("aria-label=\"Audit pages\""));
    assert_eq!(first.matches("href=\"/reviews/reviews/").count(), 50);
    assert_eq!(first.matches("href=\"/page-audits/bundles/").count(), 50);
    let first_audit = first
        .find(&format!("href=\"/page-audits/bundles/{}\"", audit_ids[0]))
        .unwrap();
    let second_audit = first
        .find(&format!("href=\"/page-audits/bundles/{}\"", audit_ids[1]))
        .unwrap();
    assert!(first_audit < second_audit);
    assert!(first.contains("contact-1"));
    assert!(!first.contains("Active disclosure hold"));
    assert!(!first.contains("Second-page metadata"));
    assert!(
        first.contains(
            "href=\"/admin?state=pending&#38;q=PRIVATE&#38;reviews_page=1\">Next results"
        )
    );
    assert!(
        first
            .contains("href=\"/admin?state=pending&#38;q=PRIVATE&#38;audits_page=1\">Next results")
    );
    let review_second =
        text(get(&router, &format!("{filters}&reviews_page=1"), Some(&cookie)).await).await;
    assert_eq!(review_second.matches("href=\"/reviews/reviews/").count(), 1);
    assert_eq!(
        review_second
            .matches("href=\"/page-audits/bundles/")
            .count(),
        50
    );
    assert!(review_second.contains(&format!("href=\"/reviews/reviews/{}\"", review_ids[50].0)));
    assert!(!review_second.contains(&format!("href=\"/reviews/reviews/{}\"", review_ids[0].0)));
    assert!(review_second.contains("Active disclosure hold"));
    assert!(review_second.contains("Second-page metadata"));
    assert!(review_second.contains("href=\"/admin?state=pending&#38;q=PRIVATE&#38;reviews_page=1&#38;audits_page=1\">Next results"));
    assert!(review_second.contains(
        "name=\"return_to\" value=\"/admin?state=pending&#38;q=PRIVATE&#38;reviews_page=1\""
    ));
    let audit_second =
        text(get(&router, &format!("{filters}&audits_page=1"), Some(&cookie)).await).await;
    assert_eq!(audit_second.matches("href=\"/reviews/reviews/").count(), 50);
    assert_eq!(
        audit_second.matches("href=\"/page-audits/bundles/").count(),
        1
    );
    assert!(audit_second.contains(&format!("href=\"/page-audits/bundles/{}\"", audit_ids[50])));
    assert!(!audit_second.contains(&format!("href=\"/page-audits/bundles/{}\"", audit_ids[0])));
    let high_page = text(
        get(
            &router,
            &format!("{filters}&reviews_page=99"),
            Some(&cookie),
        )
        .await,
    )
    .await;
    assert!(high_page.contains("reviews_page=98\">Previous results"));
    assert!(high_page.contains("contact-1"));
    assert!(!high_page.contains("Second-page metadata"));

    let audit_query = AdminEntryQuery {
        track_ids: &["page-audits", "another-audit"],
        q: "",
        state: "pending",
        page: 0,
        page_size: 50,
    };
    for q in ["straße", "%", "_", "ος"] {
        let result = store
            .admin_audit_page(&AdminEntryQuery { q, ..audit_query })
            .await
            .unwrap();
        assert_eq!(
            result
                .rows
                .iter()
                .map(|e| (e.track_id.as_str(), e.id.as_str()))
                .collect::<Vec<_>>(),
            [
                ("another-audit", audit_ids[0].as_str()),
                ("page-audits", audit_ids[0].as_str())
            ]
        );
    }
    let blank = store
        .admin_audit_page(&AdminEntryQuery {
            q: "pending private",
            ..audit_query
        })
        .await
        .unwrap();
    assert!(blank.rows.is_empty());

    for (track, id, actions) in [
        (
            &reviews,
            &review_ids[0].0,
            &[Action::Accept, Action::Publish][..],
        ),
        (&audits, &audit_ids[0], &[Action::Publish][..]),
    ] {
        for &action in actions {
            store
                .moderate(actor, track, id, action, now(), Default::default())
                .await
                .unwrap();
        }
    }
    let published =
        text(get(&router, "/admin?state=published&q=PUBLISHED", Some(&cookie)).await).await;
    assert!(published.contains(&format!("href=\"/reviews/reviews/{}\"", review_ids[0].0)));
    assert!(published.contains(&format!("href=\"/page-audits/bundles/{}\"", audit_ids[0])));
    assert_eq!(published.matches("href=\"/reviews/reviews/").count(), 1);
    assert_eq!(published.matches("href=\"/page-audits/bundles/").count(), 1);
    assert!(published.contains("contact-1"));
    let exact = text(get(&router, filters, Some(&cookie)).await).await;
    assert_eq!(exact.matches("href=\"/reviews/reviews/").count(), 50);
    assert_eq!(exact.matches("href=\"/page-audits/bundles/").count(), 50);
    assert!(!exact.contains("Next results"));
    server.abort();
}

#[tokio::test]
async fn admin_principal_and_token_governance() {
    admin_identity_governance(Arc::new(MemoryStore::default())).await;
}

#[tokio::test]
#[ignore = "requires a fresh disposable PostgreSQL database in NEXUS_TEST_DATABASE_URL"]
async fn admin_governance_postgres() {
    let url = std::env::var("NEXUS_TEST_DATABASE_URL").unwrap();
    let store = Arc::new(PgStore::connect(&url).await.unwrap());
    admin_projection_upgrade(&store).await;
    admin_track_governance(store.clone()).await;
    admin_entry_pagination(store.clone()).await;
    token_last_used_contract(store.clone(), Some(&store.pool)).await;
    admin_identity_governance(store.clone()).await;
    session_self_service(store.clone()).await;
    admin_bulk_moderation(store.clone()).await;
}

#[tokio::test]
async fn admin_bulk_moderation_memory() {
    admin_bulk_moderation(Arc::new(MemoryStore::default())).await;
}

#[tokio::test]
async fn admin_bulk_backend_error_takes_precedence() {
    admin_bulk_terminating_error(feedback_projection::ModerationFault::Backend).await;
}

#[tokio::test]
async fn admin_bulk_timeout_reports_uncertain_and_stops() {
    admin_bulk_terminating_error(feedback_projection::ModerationFault::Stall).await;
}

#[tokio::test]
async fn admin_bulk_indeterminate_commit_reports_uncertain_and_stops() {
    admin_bulk_terminating_error(feedback_projection::ModerationFault::Indeterminate).await;
}

async fn admin_bulk_terminating_error(fault: feedback_projection::ModerationFault) {
    use feedback_projection::{FeedbackProjectionStore, ModerationFault};

    let missing = "a".repeat(64);
    let interrupted_fixture = review_fixture("000202");
    let interrupted = id(&interrupted_fixture.doc);
    let store = Arc::new(FeedbackProjectionStore::with_moderation_fault(
        interrupted.clone(),
        fault,
    ));
    let (oidc, server) = mock_oidc().await;
    let router = app(store.clone(), &oidc, false).await;
    let (cookie, csrf) = session(&router, &oidc).await;
    let principal = store
        .principal_by_subject(&oidc.issuer, "test-person")
        .await
        .unwrap()
        .unwrap();
    let track = track("reviews", nexus_core::TrackKind::Dandi, false);
    let fixture = review_fixture("000203");
    let remaining = id(&fixture.doc);
    for (id, fixture) in [(&interrupted, interrupted_fixture), (&remaining, fixture)] {
        store
            .put(
                Credential::principal(&principal.id),
                &track,
                Package::Review(ReviewBundle::validate(id, fixture).unwrap()),
            )
            .await
            .unwrap();
    }

    let items = [&missing, &interrupted, &remaining].map(|id| format!("reviews:{id}"));
    let status = match fault {
        ModerationFault::Backend | ModerationFault::Indeterminate => {
            StatusCode::INTERNAL_SERVER_ERROR
        }
        ModerationFault::Stall => {
            tokio::time::pause();
            StatusCode::GATEWAY_TIMEOUT
        }
    };
    let response = form(
        &router,
        "/admin/moderation/bulk",
        &cookie,
        &[
            ("csrf", &csrf),
            ("kind", "review"),
            ("action", "accept"),
            ("return_to", "https://evil.example/"),
            ("item", &items[0]),
            ("item", &items[1]),
            ("item", &items[2]),
        ],
    )
    .await;
    let body = assert_action_html(response, status, "/admin", "Back to reviewer console").await;
    let section = |heading: &str| {
        body.split_once(heading)
            .unwrap()
            .1
            .split_once("</ul>")
            .unwrap()
            .0
    };
    assert!(section("<h2>Failed</h2>").contains(&items[0]));
    assert_eq!(
        section("<h2>Failed</h2>").contains(&items[1]),
        matches!(fault, ModerationFault::Backend)
    );
    if !matches!(fault, ModerationFault::Backend) {
        assert!(section("<h2>Uncertain</h2>").contains(&items[1]));
    }
    assert!(section("<h2>Not attempted</h2>").contains(&items[2]));
    assert_eq!(
        store
            .entry(&track, &remaining, false)
            .await
            .unwrap()
            .unwrap()
            .state,
        "pending"
    );
    assert_eq!(
        store
            .entry(&track, &interrupted, false)
            .await
            .unwrap()
            .unwrap()
            .state,
        if matches!(fault, ModerationFault::Indeterminate) {
            "accepted"
        } else {
            "pending"
        }
    );
    server.abort();
}

async fn admin_bulk_moderation(store: Arc<dyn NexusStore>) {
    use nexus_core::{NexusConfig, TrackKind};

    let (oidc, _server) = mock_oidc().await;
    let sorrel = track("sorrel", TrackKind::Dandi, false);
    let subjects = track("subjects", TrackKind::SubjectReview, false);
    let audits = track("audits", TrackKind::Audit, false);
    let router = app_with(
        store.clone(),
        &oidc,
        false,
        NexusConfig {
            tracks: vec![sorrel.clone(), subjects.clone(), audits.clone()],
            ..Default::default()
        },
        Default::default(),
    )
    .await;
    let (cookie, csrf) = session(&router, &oidc).await;
    let principal = store
        .principal_by_subject(&oidc.issuer, "test-person")
        .await
        .unwrap()
        .unwrap();
    let actor = Credential::principal(&principal.id);

    let r1 = review_fixture("000201");
    let r1_id = id(&r1.doc);
    let mut r2 = review_fixture("000202");
    r2.doc["unique_metadata"] = json!({"variant": 1});
    let r2_id = id(&r2.doc);
    let mut r3 = review_fixture("000203");
    r3.doc["unique_metadata"] = json!({"variant": 2});
    let r3_id = id(&r3.doc);

    for (rid, upload) in [(&r1_id, r1), (&r2_id, r2)] {
        store
            .put(
                actor,
                &sorrel,
                Package::Review(ReviewBundle::validate(rid, upload).unwrap()),
            )
            .await
            .unwrap();
    }
    store
        .put(
            actor,
            &subjects,
            Package::Review(ReviewBundle::validate(&r3_id, r3).unwrap()),
        )
        .await
        .unwrap();

    let a1 = audit_fixture();
    let a1_id = id(&a1.doc);
    store
        .put(
            actor,
            &audits,
            Package::Audit(
                AuditBundle::validate_for_track(&audits.audit_spec().unwrap(), &a1_id, a1).unwrap(),
            ),
        )
        .await
        .unwrap();

    let console = text(get(&router, "/admin", Some(&cookie)).await).await;
    for (kind, track, id) in [
        ("review", "sorrel", &r1_id),
        ("review", "sorrel", &r2_id),
        ("review", "subjects", &r3_id),
        ("audit", "audits", &a1_id),
    ] {
        assert_eq!(
            console
                .matches(&format!("aria-label=\"Select {kind} {track}:{id}\""))
                .count(),
            1
        );
    }
    let mut labels = std::collections::BTreeSet::new();
    for input in console.split("name=\"item\"").skip(1) {
        let attributes = input.split_once('>').unwrap().0;
        let label = attributes.split_once("aria-label=\"").unwrap().1;
        assert!(labels.insert(label.split_once('"').unwrap().0));
    }
    assert_eq!(console.matches(">Accept selected</button>").count(), 1);
    assert_eq!(console.matches(">Reject selected</button>").count(), 1);
    assert_eq!(console.matches(">Unpublish selected</button>").count(), 2);

    // 1. Unauthenticated -> 401 with /auth/login
    let unauth = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/moderation/bulk")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "csrf={csrf}&kind=review&action=accept&item=sorrel:{r1_id}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    let unauth_body = text(unauth).await;
    assert!(unauth_body.contains("/auth/login"));

    // 2. Bad CSRF -> 403, zero mutations
    let bad_csrf = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/moderation/bulk")
                .header("cookie", &cookie)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "csrf=wrong&kind=review&action=accept&item=sorrel:{r1_id}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_csrf.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        store
            .entry(&sorrel, &r1_id, false)
            .await
            .unwrap()
            .unwrap()
            .state,
        "pending"
    );

    // 3. Forged action=publish -> 400, zero mutations
    let forged_publish = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/moderation/bulk")
                .header("cookie", &cookie)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "csrf={csrf}&kind=review&action=publish&item=sorrel:{r1_id}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forged_publish.status(), StatusCode::BAD_REQUEST);

    // 4. Forged kind=audit&action=accept / reject -> 400, zero mutations
    for bad_action in ["accept", "reject"] {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/admin/moderation/bulk")
                    .header("cookie", &cookie)
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "csrf={csrf}&kind=audit&action={bad_action}&item=audits:{a1_id}"
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    // 5. Empty selection, malformed item, wrong track kind, >50 items -> 400
    let empty = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/moderation/bulk")
                .header("cookie", &cookie)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!("csrf={csrf}&kind=review&action=accept")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(empty.status(), StatusCode::BAD_REQUEST);

    let malformed = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/moderation/bulk")
                .header("cookie", &cookie)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "csrf={csrf}&kind=review&action=accept&item=badformat"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(malformed.status(), StatusCode::BAD_REQUEST);

    let wrong_kind = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/moderation/bulk")
                .header("cookie", &cookie)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "csrf={csrf}&kind=review&action=accept&item=audits:{a1_id}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_kind.status(), StatusCode::BAD_REQUEST);

    let mut oversized_body = format!("csrf={csrf}&kind=review&action=accept");
    for _ in 0..51 {
        oversized_body.push_str(&format!("&item=sorrel:{r1_id}"));
    }
    let oversized = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/moderation/bulk")
                .header("cookie", &cookie)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(oversized_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(oversized.status(), StatusCode::BAD_REQUEST);

    // 6. Bulk accept across mixed tracks with duplicate item deduplicated -> 303 redirect
    let bulk_accept = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/moderation/bulk")
                .header("cookie", &cookie)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "csrf={csrf}&return_to=%2Fadmin%2Fsorrel&kind=review&action=accept&item=sorrel:{r1_id}&item=sorrel:{r1_id}&item=subjects:{r3_id}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bulk_accept.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        bulk_accept.headers().get("location").unwrap(),
        "/admin/sorrel"
    );
    assert_eq!(
        store
            .entry(&sorrel, &r1_id, false)
            .await
            .unwrap()
            .unwrap()
            .state,
        "accepted"
    );
    assert_eq!(
        store
            .entry(&subjects, &r3_id, false)
            .await
            .unwrap()
            .unwrap()
            .state,
        "accepted"
    );

    // 7. Publish r1 and a1 individually, then bulk unpublish both reviews/audits
    store
        .moderate(
            actor,
            &sorrel,
            &r1_id,
            Action::Publish,
            now(),
            PublicationApproval::default(),
        )
        .await
        .unwrap();
    store
        .moderate(
            actor,
            &audits,
            &a1_id,
            Action::Publish,
            now(),
            PublicationApproval::default(),
        )
        .await
        .unwrap();

    // Partial completion: r2 (pending) + r1 (published) with action=accept, plus unsafe return_to
    let partial = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/moderation/bulk")
                .header("cookie", &cookie)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "csrf={csrf}&return_to=https://evil.example&kind=review&action=accept&item=sorrel:{r2_id}&item=sorrel:{r1_id}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(partial.status(), StatusCode::OK);
    let partial_body = text(partial).await;
    assert!(partial_body.contains("Succeeded: 1 · Uncertain: 0 · Failed: 1 · Not attempted: 0"));
    assert!(partial_body.contains(&format!("sorrel:{r2_id}")));
    assert!(partial_body.contains(&format!("sorrel:{r1_id}")));
    assert!(partial_body.contains("href=\"/admin\""));
    assert_eq!(
        store
            .entry(&sorrel, &r2_id, false)
            .await
            .unwrap()
            .unwrap()
            .state,
        "accepted"
    );
    assert!(
        store
            .entry(&sorrel, &r1_id, false)
            .await
            .unwrap()
            .unwrap()
            .published_at
            .is_some()
    );

    // Bulk unpublish reviews and audits
    let unpub_rev = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/moderation/bulk")
                .header("cookie", &cookie)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "csrf={csrf}&kind=review&action=unpublish&item=sorrel:{r1_id}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unpub_rev.status(), StatusCode::SEE_OTHER);
    assert!(
        store
            .entry(&sorrel, &r1_id, false)
            .await
            .unwrap()
            .unwrap()
            .published_at
            .is_none()
    );

    let unpub_aud = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/moderation/bulk")
                .header("cookie", &cookie)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "csrf={csrf}&kind=audit&action=unpublish&item=audits:{a1_id}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unpub_aud.status(), StatusCode::SEE_OTHER);
    assert!(
        store
            .entry(&audits, &a1_id, false)
            .await
            .unwrap()
            .unwrap()
            .published_at
            .is_none()
    );

    // Bulk reject
    let bulk_reject = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/admin/moderation/bulk")
                .header("cookie", &cookie)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "csrf={csrf}&kind=review&action=reject&item=sorrel:{r2_id}"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bulk_reject.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        store
            .entry(&sorrel, &r2_id, false)
            .await
            .unwrap()
            .unwrap()
            .state,
        "rejected"
    );
}

async fn admin_projection_upgrade(store: &PgStore) {
    use sqlx::migrate::Migrate;

    let migrations = sqlx::migrate!("../../migrations");
    let mut conn = store.pool.acquire().await.unwrap();
    conn.ensure_migrations_table().await.unwrap();
    conn.apply(migrations.iter().next().unwrap()).await.unwrap();
    sqlx::raw_sql(
        "INSERT INTO principals (id, issuer, subject) VALUES ('legacy-p', 'legacy', 'Legacy STRAẞE');
         INSERT INTO api_tokens (id, principal_id, digest, scopes)
             VALUES ('legacy-t', 'legacy-p', repeat('a',64), ARRAY['legacy%_STRAẞE']);
         INSERT INTO dandisets (id,track_id) VALUES ('000123','legacy-review');
         INSERT INTO reviews (id,dandiset_id,owner,document,created_at,track_id)
             VALUES (repeat('b',64),'000123','legacy-p',
             '{\"dandiset\":{\"version\":\"Legacy STRAẞE\"},\"created_at\":\"2026-10-04T22:00:02.000000002+01:00\"}',
             '2026-10-04T21:00:02Z','legacy-review');
         INSERT INTO audit_bundles (id,owner,document,created_at,track_id)
             VALUES (repeat('c',64),'legacy-p',
             '{\"title\":\"Legacy STRAẞE\",\"created_at\":\"2026-10-04T21:00:02.000000001Z\"}',
             '2026-10-04T21:00:02Z','legacy-audit'),
             (repeat('d',64),'legacy-p',
             '{\"title\":\"Legacy STRAẞE\",\"created_at\":\"2026-10-04T22:00:02.000000002+01:00\"}',
             '2026-10-04T21:00:02Z','legacy-audit');"
    ).execute(&mut *conn).await.unwrap();
    drop(conn);
    migrations.run(&store.pool).await.unwrap();
    store.ready().await.unwrap();
    assert_legacy_admin_pages(store).await;
    sqlx::raw_sql(
        "UPDATE principals SET admin_search = NULL;
         UPDATE api_tokens SET admin_search = NULL;
         UPDATE reviews SET admin_search = NULL;
         UPDATE audit_bundles SET admin_search = NULL;
         INSERT INTO audit_bundles (id,owner,document,created_at,track_id)
             SELECT lpad(i::text,64,'0'), 'legacy-p', '{\"title\":\"Older writer\"}',
                    '2026-10-04T21:00:02Z', 'rollback-audit'
             FROM generate_series(1,33) AS i;
         CREATE FUNCTION test_fail_projection_batch() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
             IF NEW.track_id = 'rollback-audit' AND NEW.id = lpad('31',64,'0') THEN
                 RAISE EXCEPTION 'test backfill interruption';
             END IF;
             RETURN NEW;
         END; $$;
         CREATE TRIGGER test_fail_projection_batch BEFORE UPDATE OF admin_search ON audit_bundles
             FOR EACH ROW EXECUTE FUNCTION test_fail_projection_batch();",
    )
    .execute(&store.pool)
    .await
    .unwrap();
    // The failed batch is rolled back, but the previously committed batch survives.
    assert!(
        store
            .migrate()
            .await
            .unwrap_err()
            .to_string()
            .contains("test backfill interruption")
    );
    let projected: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_bundles WHERE admin_search IS NOT NULL")
            .fetch_one(&store.pool)
            .await
            .unwrap();
    assert_eq!(projected, 32);
    sqlx::raw_sql(
        "DROP TRIGGER test_fail_projection_batch ON audit_bundles;
         DROP FUNCTION test_fail_projection_batch();",
    )
    .execute(&store.pool)
    .await
    .unwrap();
    store.migrate().await.unwrap();
    store.ready().await.unwrap();
    store.migrate().await.unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT (SELECT count(*) FROM audit_bundles WHERE admin_search IS NULL)
                  + (SELECT count(*) FROM reviews WHERE admin_search IS NULL)
                  + (SELECT count(*) FROM principals WHERE admin_search IS NULL)
                  + (SELECT count(*) FROM api_tokens WHERE admin_search IS NULL)"
        )
        .fetch_one(&store.pool)
        .await
        .unwrap(),
        0
    );
    assert_legacy_admin_pages(store).await;
    let older = store
        .admin_audit_page(&AdminEntryQuery {
            track_ids: &["rollback-audit"],
            q: "older writer",
            state: "pending",
            page: 0,
            page_size: 50,
        })
        .await
        .unwrap();
    assert_eq!(older.rows.len(), 33);
}

async fn assert_legacy_admin_pages(store: &PgStore) {
    assert_eq!(
        store
            .admin_principal_page("legacy straße", 0, 50)
            .await
            .unwrap()
            .rows[0]
            .id,
        "legacy-p"
    );
    let by_scope = AdminTokenQuery {
        q: "%_straße",
        owner_filter: Some("legacy-p"),
        now: now(),
        page: 0,
        page_size: 50,
    };
    let tokens = store.admin_token_page(&by_scope).await.unwrap();
    assert_eq!(tokens.rows[0].0.id, "legacy-t");
    assert_eq!(tokens.rows[0].0.last_used_at, None);
    let tokens = store
        .admin_token_page(&AdminTokenQuery {
            q: "legacy straße",
            owner_filter: None,
            ..by_scope
        })
        .await
        .unwrap();
    assert_eq!(tokens.rows[0].0.id, "legacy-t");
    assert_eq!(tokens.rows[0].1.as_deref(), Some("Legacy STRAẞE"));
    let query = AdminEntryQuery {
        track_ids: &["legacy-review", "legacy-audit"],
        q: "legacy straße",
        state: "pending",
        page: 0,
        page_size: 50,
    };
    assert_eq!(
        store.admin_review_page(&query).await.unwrap().rows[0].id,
        "b".repeat(64)
    );
    let audits = store.admin_audit_page(&query).await.unwrap();
    assert_eq!(
        audits
            .rows
            .into_iter()
            .map(|row| row.id)
            .collect::<Vec<_>>(),
        ["d".repeat(64), "c".repeat(64)]
    );
}

#[tokio::test]
async fn token_last_used_memory() {
    token_last_used_contract(Arc::new(MemoryStore::default()), None).await;
}

async fn token_last_used_contract(store: Arc<dyn NexusStore>, pool: Option<&sqlx::PgPool>) {
    let (oidc, server) = mock_oidc().await;
    let router = app(store.clone(), &oidc, false).await;
    let (admin, csrf) = session(&router, &oidc).await;
    let owner = store
        .principal_by_subject(&oidc.issuer, "test-person")
        .await
        .unwrap()
        .unwrap();
    let actor = Credential::principal(&owner.id);
    let minted = form(
        &router,
        "/admin/tokens",
        &admin,
        &[("csrf", &csrf), ("expiry_days", "1")],
    )
    .await;
    assert_eq!(minted.status(), 200);
    let bearer = hidden(&text(minted).await, "id=\"new-token\">", '<');
    let (id, _) = bearer
        .strip_prefix("nxs_")
        .unwrap()
        .split_once('_')
        .unwrap();
    let last_used = async |id: &str| store.token(id).await.unwrap().unwrap().last_used_at;
    assert_eq!(last_used(id).await, None);
    if let Some(pool) = pool {
        let bound = std::time::Duration::from_secs(1);
        let mut locked = pool.begin().await.unwrap();
        sqlx::query("SELECT id FROM api_tokens WHERE id=$1 FOR UPDATE")
            .bind(id)
            .fetch_one(&mut *locked)
            .await
            .unwrap();
        // Check the SQL skips the lock independently of the auth timeout.
        tokio::time::timeout(bound, store.touch_token_last_used(id, now(), 60))
            .await
            .expect("telemetry waited on the locked row")
            .unwrap();
        let response = tokio::time::timeout(bound, whoami(&router, &bearer))
            .await
            .expect("authentication waited on telemetry");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(last_used(id).await, None);
        locked.rollback().await.unwrap();
    }
    let never = text(get(&router, "/admin/tokens?q=Never", Some(&admin)).await).await;
    assert!(never.contains(id));
    assert!(never.contains("Last used: Never"));
    let before = now();
    assert_eq!(whoami(&router, &bearer).await.status(), 200);
    let first = last_used(id).await.unwrap();
    assert!((before..=now()).contains(&first));
    assert_eq!(whoami(&router, &bearer).await.status(), 200);
    assert_eq!(last_used(id).await, Some(first));
    let displayed = chrono::DateTime::from_timestamp(first, 0)
        .unwrap()
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let mut params = url::form_urlencoded::Serializer::new(String::new());
    params.append_pair("q", &displayed);
    let path = format!("/admin/tokens?{}", params.finish());
    let matched = text(get(&router, &path, Some(&admin)).await).await;
    assert!(matched.contains(id));
    assert!(matched.contains(&format!("Last used: {displayed}")));
    assert!(
        !text(get(&router, "/admin/tokens?q=Never", Some(&admin)).await)
            .await
            .contains(id)
    );

    let expiry = now() + 3600;
    for (index, reject) in [
        "bad-digest",
        "expired",
        "revoked",
        "disabled",
        "wrong-scope",
        "stale",
    ]
    .into_iter()
    .enumerate()
    {
        let principal = if reject == "disabled" {
            store
                .provision_principal("last-used-disabled", &oidc.issuer, "Last-use disabled")
                .await
                .unwrap()
                .id
        } else {
            owner.id.clone()
        };
        let id = format!("{:032x}", 1000 + index);
        let secret = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([index as u8; 32]);
        let mut token = credential_cases(
            &id,
            &principal,
            Some(if reject == "expired" {
                now() - 1
            } else {
                expiry
            }),
        );
        if reject != "bad-digest" {
            token.digest = sha256(secret.as_bytes());
        }
        if reject == "wrong-scope" {
            token.scopes = vec!["read".into()];
        }
        store
            .create_token(Credential::principal(&principal), token)
            .await
            .unwrap();
        if reject == "revoked" {
            store.revoke(actor, &id, now()).await.unwrap();
        }
        if reject == "disabled" {
            store.disable(actor, &principal, now()).await.unwrap();
        }
        let at = now();
        if reject == "stale" {
            store.touch_token_last_used(&id, at - 60, 60).await.unwrap();
        }
        let status = whoami(&router, &format!("nxs_{id}_{secret}"))
            .await
            .status();
        if reject == "stale" {
            assert_eq!(status, 200);
            assert!((at..=now()).contains(&last_used(&id).await.unwrap()));
        } else {
            assert_eq!(
                status,
                if reject == "wrong-scope" { 403 } else { 401 },
                "{reject}"
            );
            assert_eq!(last_used(&id).await, None, "{reject}");
            if reject == "revoked" {
                store.touch_token_last_used(&id, now(), 60).await.unwrap();
                assert_eq!(last_used(&id).await, None);
            }
        }
    }

    let id = "last-use-boundary";
    let token = credential_cases(id, &owner.id, Some(161));
    store.create_token(actor, token).await.unwrap();
    for (at, expected) in [(100, 100), (159, 100), (160, 160), (161, 160), (220, 160)] {
        store.touch_token_last_used(id, at, 60).await.unwrap();
        assert_eq!(last_used(id).await, Some(expected));
    }
    for (index, epoch) in [
        i64::MIN,
        chrono::DateTime::<chrono::Utc>::MIN_UTC.timestamp(),
        -62167219200, // Year 0000.
        253402300800, // Year +10000.
        chrono::DateTime::<chrono::Utc>::MAX_UTC.timestamp(),
        i64::MAX,
    ]
    .into_iter()
    .enumerate()
    {
        let id = format!("last-use-epoch-{index}");
        store
            .create_token(actor, credential_cases(&id, &owner.id, Some(epoch)))
            .await
            .unwrap();
        let q = chrono::DateTime::from_timestamp(epoch, 0)
            .map(|t| {
                t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                    .to_lowercase()
            })
            .unwrap_or_else(|| epoch.to_string());
        let page = store
            .admin_token_page(&AdminTokenQuery {
                q: &q,
                owner_filter: Some(&owner.id),
                now: now(),
                page: 0,
                page_size: 50,
            })
            .await
            .unwrap();
        assert_eq!(page.rows.len(), 1, "{q}");
        assert_eq!(page.rows[0].0.id, id, "{q}");
        assert_eq!(page.rows[0].1, None);
    }
    server.abort();
}

async fn admin_identity_governance(store: Arc<dyn NexusStore>) {
    let (oidc, server) = mock_oidc().await;
    let router = app(store.clone(), &oidc, false).await;
    let (admin, csrf) = session(&router, &oidc).await;
    let admin_id = store
        .principal_by_subject(&oidc.issuer, "test-person")
        .await
        .unwrap()
        .unwrap()
        .id;
    oidc.alternate_reviewer.store(true, Ordering::Relaxed);
    let reviewer = login_cookie(&router, &oidc).await;
    let reviewer_id = store
        .principal_by_subject(&oidc.issuer, "alternate-reviewer")
        .await
        .unwrap()
        .unwrap()
        .id;
    let page = text(get(&router, "/admin", Some(&admin)).await).await;
    assert!(page.contains("<h2>Principals</h2>"));
    assert!(page.contains(&format!("name=\"principal\" value=\"{reviewer_id}\"")));
    assert!(!page.contains(&format!("name=\"principal\" value=\"{admin_id}\"")));
    assert!(
        !text(get(&router, "/admin", Some(&reviewer)).await)
            .await
            .contains("<h2>Principals</h2>")
    );
    let disable_path = "/admin/principals/disable";
    let response = form(
        &router,
        disable_path,
        &admin,
        &[
            ("csrf", &csrf),
            ("principal", &admin_id),
            ("return_to", "/admin?q=active"),
        ],
    )
    .await;
    let html = assert_action_html(
        response,
        StatusCode::BAD_REQUEST,
        "/admin?q=active",
        "Back to reviewer console",
    )
    .await;
    assert!(html.contains("cannot disable your own principal"));
    assert_redirect(
        &form(
            &router,
            disable_path,
            &admin,
            &[
                ("csrf", &csrf),
                ("principal", &reviewer_id),
                ("return_to", "/admin/reviews"),
            ],
        )
        .await,
        "/admin/reviews",
    );
    assert!(
        store
            .principal(&reviewer_id)
            .await
            .unwrap()
            .unwrap()
            .disabled_at
            .is_some()
    );
    assert_redirect(
        &get(&router, "/admin", Some(&reviewer)).await,
        "/auth/login?next=%2Fadmin",
    );
    let enable_path = format!("/admin/principals/{reviewer_id}/enable");
    let page = text(get(&router, "/admin", Some(&admin)).await).await;
    assert!(page.contains(&enable_path));
    assert!(page.contains(">Disabled</td>"));
    let filtered = text(get(&router, "/admin?q=+dIsAbLeD+", Some(&admin)).await).await;
    assert!(filtered.contains(&enable_path));
    assert!(!filtered.contains(">Active</td>"));
    assert_eq!(
        form(&router, &enable_path, &admin, &[("csrf", "wrong")])
            .await
            .status(),
        403
    );
    assert_redirect(
        &form(
            &router,
            &enable_path,
            &admin,
            &[("csrf", &csrf), ("return_to", "/admin/reviews")],
        )
        .await,
        "/admin/reviews",
    );
    assert!(
        store
            .principal(&reviewer_id)
            .await
            .unwrap()
            .unwrap()
            .disabled_at
            .is_none()
    );
    let (reviewer, reviewer_csrf) = session(&router, &oidc).await;
    assert_eq!(
        form(
            &router,
            &enable_path,
            &reviewer,
            &[("csrf", &reviewer_csrf)]
        )
        .await
        .status(),
        403
    );

    let mint = form(
        &router,
        "/admin/tokens",
        &reviewer,
        &[("csrf", &reviewer_csrf)],
    )
    .await;
    assert_eq!(mint.status(), 200);
    let user_token = hidden(&text(mint).await, "id=\"new-token\">", '<');
    let user_id = user_token.split('_').nth(1).unwrap();
    let admin_token = "a".repeat(32);
    let mut control = credential_cases(&admin_token, &admin_id, None);
    control.track_scope = Some(vec!["all".into()]);
    control.subject_allowlist = Some(vec!["control-subject".into()]);
    store
        .create_token(Credential::principal(&admin_id), control)
        .await
        .unwrap();
    let managed_id = "b".repeat(32);
    let workload = store
        .provision_principal(
            &"w".repeat(43),
            nexus_server::db::WORKLOAD_PRINCIPAL_ISSUER,
            "workload:managed-test",
        )
        .await
        .unwrap();
    let mut managed = credential_cases(&managed_id, &workload.id, None);
    managed.track_scope = Some(vec!["all".into()]);
    managed.subject_allowlist = Some(vec!["managed-only-subject".into()]);
    managed.managed_name = Some("managed-test".into());
    managed.managed_output_path = Some("/run/nexus/managed-test".into());
    store
        .begin_token_reconciliation()
        .await
        .unwrap()
        .create_managed_token(managed)
        .await
        .unwrap();
    let listing = text(get(&router, "/admin/tokens", Some(&reviewer)).await).await;
    assert!(listing.contains(user_id));
    assert!(!listing.contains(&managed_id));
    assert!(!listing.contains(&admin_token));
    let revoke = |id: &str| format!("/admin/tokens/{id}/revoke");
    assert_eq!(
        form(
            &router,
            &revoke(&admin_token),
            &reviewer,
            &[("csrf", &reviewer_csrf)]
        )
        .await
        .status(),
        404
    );
    let listing = text(get(&router, "/admin/tokens", Some(&admin)).await).await;
    for marker in [
        user_id,
        &reviewer_id,
        "alternate-reviewer",
        &managed_id,
        "workload:managed-test",
        ">Managed</span>",
        "User-minted",
    ] {
        assert!(listing.contains(marker), "{marker}");
    }
    assert!(listing.contains(&revoke(user_id)));
    assert!(!listing.contains(&revoke(&managed_id)));
    let denied = form(
        &router,
        &revoke(&managed_id),
        &admin,
        &[
            ("csrf", &csrf),
            ("return_to", "/admin/tokens/%2e%2e/reviews"),
        ],
    )
    .await;
    assert_action_html(
        denied,
        StatusCode::NOT_FOUND,
        "/admin/tokens",
        "Back to workload tokens",
    )
    .await;
    assert!(
        store
            .token(&managed_id)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_none()
    );
    assert_redirect(
        &form(
            &router,
            &revoke(user_id),
            &admin,
            &[
                ("csrf", &csrf),
                ("return_to", "/admin/tokens?q=user-minted&page=1"),
            ],
        )
        .await,
        "/admin/tokens?q=user-minted&page=1",
    );
    assert_eq!(whoami(&router, &user_token).await.status(), 401);
    let managed_search =
        text(get(&router, "/admin/tokens?q=MANAGED-TEST", Some(&admin)).await).await;
    assert!(managed_search.contains(&managed_id));
    assert!(!managed_search.contains(user_id));
    let allow_search = text(
        get(
            &router,
            "/admin/tokens?q=managed-only-subject",
            Some(&admin),
        )
        .await,
    )
    .await;
    assert!(allow_search.contains(&managed_id));
    assert!(!allow_search.contains(&admin_token));
    let unauthenticated_feedback = send(
        &router,
        request(Method::POST, "/admin/sorrel/feedback"),
        Body::from(vec![b'x'; 3 * 1024 * 1024]),
    )
    .await;
    assert_eq!(unauthenticated_feedback.status(), StatusCode::UNAUTHORIZED);
    let digest = store.token(user_id).await.unwrap().unwrap().digest;
    let digest_search =
        text(get(&router, &format!("/admin/tokens?q={digest}"), Some(&admin)).await).await;
    assert!(digest_search.contains("No tokens."));
    assert!(!digest_search.contains(user_id));
    for path in [
        "/admin/tokens?page=-1".into(),
        "/admin/tokens?q=one&q=two".into(),
        format!("/admin/tokens?q={}", "x".repeat(201)),
    ] {
        assert_eq!(
            get(&router, &path, Some(&admin)).await.status(),
            StatusCode::BAD_REQUEST
        );
    }

    for index in 0..51 {
        if index == 50 {
            let principals = store
                .admin_principal_page("queue operator", 0, 50)
                .await
                .unwrap();
            assert_eq!(principals.rows.len(), 50);
            assert!(!principals.has_next);
            let tokens = store
                .admin_token_page(&AdminTokenQuery {
                    q: "queue-list",
                    owner_filter: None,
                    now: now(),
                    page: 0,
                    page_size: 50,
                })
                .await
                .unwrap();
            assert_eq!(tokens.rows.len(), 50);
            assert!(!tokens.has_next);
        }
        let suffix = if index == 50 { " STRAẞE%_ ΟΣ" } else { "" };
        store
            .provision_principal(
                &format!("{index:043}"),
                &oidc.issuer,
                &format!("Queue operator {index:02}{suffix}"),
            )
            .await
            .unwrap();
        let token_id = format!("{index:032x}");
        let mut token = credential_cases(&token_id, &admin_id, None);
        token.scopes.push("queue-list:read".into());
        if index == 50 {
            token.scopes.push("STRAẞE%_ ΟΣ".into());
        }
        token.digest = sha256(token_id.as_bytes());
        store
            .create_token(Credential::principal(&admin_id), token)
            .await
            .unwrap();
    }
    let first = text(get(&router, "/admin?q=Queue+operator", Some(&admin)).await).await;
    assert!(first.contains("aria-label=\"Principal pages\""));
    assert!(first.contains("Queue operator 00"));
    assert!(!first.contains("Queue operator 50"));
    assert!(first.contains("href=\"/admin?q=Queue+operator&#38;principals_page=1\">Next results"));
    let second = text(
        get(
            &router,
            "/admin?q=Queue+operator&principals_page=1",
            Some(&admin),
        )
        .await,
    )
    .await;
    assert!(!second.contains("Queue operator 00"));
    assert!(second.contains("Queue operator 50"));
    assert!(
        second
            .contains("name=\"return_to\" value=\"/admin?q=Queue+operator&#38;principals_page=1\"")
    );
    let first = text(get(&router, "/admin/tokens?q=QUEUE-LIST", Some(&admin)).await).await;
    assert!(first.contains("aria-label=\"Token pages\""));
    assert!(first.contains("href=\"/admin/tokens?q=QUEUE-LIST&#38;page=1\">Next results"));
    assert_eq!(first.matches("queue-list:read").count(), 50);
    let second = text(get(&router, "/admin/tokens?q=QUEUE-LIST&page=1", Some(&admin)).await).await;
    assert!(second.contains(&revoke(&format!("{:032x}", 50))));
    assert_eq!(second.matches("queue-list:read").count(), 1);
    assert!(second.contains("name=\"return_to\" value=\"/admin/tokens?q=QUEUE-LIST&#38;page=1\""));
    for (q, expected) in [
        ("operator 50 straße", 1),
        ("operator 50 straße%", 1),
        ("operator 50 straße%_", 1),
        ("%_ ος", 1),
        ("operator 50 straße__", 0),
    ] {
        let principals = store.admin_principal_page(q, 0, 50).await.unwrap();
        assert_eq!(principals.rows.len(), expected, "{q}");
        if let Some(principal) = principals.rows.first() {
            assert!(principal.subject.starts_with("Queue operator 50"));
        }
    }
    for q in ["straße", "%", "%_", "ος"] {
        let tokens = store
            .admin_token_page(&AdminTokenQuery {
                q,
                owner_filter: Some(&admin_id),
                now: now(),
                page: 0,
                page_size: 50,
            })
            .await
            .unwrap();
        assert_eq!(tokens.rows.len(), 1);
        assert_eq!(tokens.rows[0].0.id, format!("{:032x}", 50));
    }
    let reviewer_query = reviewer_id.to_lowercase();
    let admin_query = admin_id.to_lowercase();
    for (filter, q) in [
        (Some(reviewer_id.as_str()), reviewer_query.as_str()),
        (Some(reviewer_id.as_str()), "alternate-reviewer"),
        (Some(reviewer_id.as_str()), admin_query.as_str()),
        (None, "queue-list:read active"),
    ] {
        let tokens = store
            .admin_token_page(&AdminTokenQuery {
                q,
                owner_filter: filter,
                now: now(),
                page: 0,
                page_size: 50,
            })
            .await
            .unwrap();
        assert!(tokens.rows.is_empty(), "{q}");
    }
    server.abort();
}

#[test]
fn evidence_pointer_resolves_in_json_larger_than_a_manifest() {
    let mut review = review_fixture("000123");
    let bytes = format!(
        r#"{{"padding":"{}","evidence":true}}"#,
        "x".repeat(nexus_core::json::MAX_MANIFEST_BYTES + 1)
    )
    .into_bytes();
    let path = "artifacts/curation.json";
    let digest = sha256(&bytes);
    review.doc["files"].as_array_mut().unwrap().insert(
        0,
        json!({"path":path,"kind":"curation","sha256":digest,"size_bytes":bytes.len()}),
    );
    review.doc["findings"][0]["evidence"][0] =
        json!({"artifact_sha256":digest,"pointer":"/evidence"});
    assert!(parse_json(&bytes).is_err());
    review.files.insert(path.into(), bytes);
    ReviewBundle::validate(&id(&review.doc), review).unwrap();
}

async fn store_roundtrip(store: Arc<dyn NexusStore>) {
    store.ready().await.unwrap();
    let mut review = review_fixture("000123");
    review.doc["assets"][0]["analysis_sample_rate_hz"] = parse_json(b"1e-05").unwrap();
    review.doc["timing"] = nexus_core::parse_json(br#"{"cost_usd":1e-40000}"#).unwrap();
    let rid = id(&review.doc);
    let principal = store
        .provision_principal("test-roundtrip", "mock://exact/", "db-reviewer")
        .await
        .unwrap();
    assert_eq!(
        store
            .provision_principal("other", "mock://exact/", "db-reviewer")
            .await
            .unwrap()
            .id,
        principal.id
    );
    let package = || Package::Review(ReviewBundle::validate(&rid, review.clone()).unwrap());
    let credential = Credential::principal(&principal.id);
    let (first, second) = tokio::join!(
        store.put(credential, &REVIEWS, package()),
        store.put(credential, &REVIEWS, package())
    );
    assert_ne!(first.unwrap(), second.unwrap());
    assert!(store.entry(&REVIEWS, &rid, true).await.unwrap().is_none());
    assert_eq!(
        store
            .entry(&REVIEWS, &rid, false)
            .await
            .unwrap()
            .unwrap()
            .document["timing"]["cost_usd"]
            .to_string(),
        "0.0"
    );
    for doc in [metadata(json!({"first":1})), metadata(json!({"second":2}))] {
        store
            .put_metadata(
                credential,
                &REVIEWS,
                DandisetMetadata::validate("000123", doc).unwrap(),
            )
            .await
            .unwrap();
    }
    let future = 1_800_000_000;
    let sent = sent_feedback(&rid);
    let (record, timer) = FeedbackRecord::validate(&sent, future).unwrap();
    assert_eq!(timer.due.unwrap() - timer.first.unwrap(), 14 * 86400);
    assert_eq!(timer.eligible.unwrap() - timer.first.unwrap(), 30 * 86400);
    assert_eq!(record.bucket(timer, timer.due.unwrap()), "reminder_due");
    assert_eq!(
        record.bucket(timer, timer.eligible.unwrap()),
        "publish_eligible_ghosted"
    );
    store
        .put_feedback(credential, &REVIEWS, record, timer, sent.clone())
        .await
        .unwrap();
    store
        .moderate(
            credential,
            &REVIEWS,
            &rid,
            Action::Accept,
            future,
            PublicationApproval::default(),
        )
        .await
        .unwrap();
    let digest = id(&store
        .metadata(&REVIEWS, "000123", false)
        .await
        .unwrap()
        .unwrap());
    let approval = || PublicationApproval {
        dandiset_meta_sha256: Some(&digest),
        ..Default::default()
    };
    assert!(matches!(
        store
            .moderate(
                credential,
                &REVIEWS,
                &rid,
                Action::Publish,
                timer.eligible.unwrap() - 1,
                approval()
            )
            .await,
        Err(StoreError::Conflict)
    ));
    store
        .moderate(
            credential,
            &REVIEWS,
            &rid,
            Action::Publish,
            timer.eligible.unwrap(),
            approval(),
        )
        .await
        .unwrap();
    store
        .moderate(
            credential,
            &REVIEWS,
            &rid,
            Action::Unpublish,
            future,
            PublicationApproval::default(),
        )
        .await
        .unwrap();
    let mut tampered = sent.clone();
    tampered["recipient"] = json!("different@example.test");
    tampered["events"][0]["recipient"] = tampered["recipient"].clone();
    let (record, timer) = FeedbackRecord::validate(&tampered, future).unwrap();
    assert!(
        store
            .put_feedback(credential, &REVIEWS, record, timer, tampered)
            .await
            .is_err()
    );
    let mut disclosed = sent;
    disclosed["status"] = json!("no_response_published");
    disclosed["published_at"] = json!("2026-01-31T00:00:00Z");
    disclosed["events"].as_array_mut().unwrap().push(
        json!({"at":"2026-01-31T00:00:00Z","status":"no_response_published","actor":"reviewer"}),
    );
    let (record, timer) = FeedbackRecord::validate(&disclosed, future).unwrap();
    store
        .put_feedback(credential, &REVIEWS, record, timer, disclosed)
        .await
        .unwrap();
    assert!(
        store
            .feedback(&REVIEWS, Some("000123"), true)
            .await
            .unwrap()
            .is_empty()
    );
    store
        .moderate(
            credential,
            &REVIEWS,
            &rid,
            Action::Publish,
            future,
            approval(),
        )
        .await
        .unwrap();
    assert_eq!(
        store
            .feedback(&REVIEWS, Some("000123"), true)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        store
            .metadata(&REVIEWS, "000123", true)
            .await
            .unwrap()
            .unwrap()["unique_metadata"],
        json!({"first":1,"second":2})
    );
    let bytes = &review.files["artifacts/report.html"];
    assert_eq!(
        store
            .artifact(&REVIEWS, &sha256(bytes), true)
            .await
            .unwrap()
            .unwrap()
            .data,
        *bytes
    );
    let audit = audit_fixture();
    let pid = id(&audit.doc);
    assert!(
        store
            .put(
                credential,
                &AUDITS,
                Package::Audit(
                    AuditBundle::validate_for_track(&AUDITS.audit_spec().unwrap(), &pid, audit)
                        .unwrap()
                )
            )
            .await
            .unwrap()
    );
    assert!(store.entry(&AUDITS, &pid, true).await.unwrap().is_none());
    store
        .moderate(
            credential,
            &AUDITS,
            &pid,
            Action::Publish,
            future,
            PublicationApproval::default(),
        )
        .await
        .unwrap();
    assert!(store.entry(&AUDITS, &pid, true).await.unwrap().is_some());
}

async fn session(nexus: &Router, oidc: &Mock) -> (String, String) {
    let cookie = login_cookie(nexus, oidc).await;
    let csrf = hidden(
        &text(get(nexus, "/admin", Some(&cookie)).await).await,
        "name=\"csrf\" value=\"",
        '"',
    );
    (cookie, csrf)
}

async fn login_cookie(nexus: &Router, oidc: &Mock) -> String {
    let (callback, binding) = begin(nexus, oidc).await;
    let login = get(nexus, &callback, Some(&binding)).await;
    assert_eq!(login.status(), 303);
    login.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn audit_routes(store: Arc<dyn NexusStore>) -> (String, String) {
    let (oidc, provider) = mock_oidc().await;
    let nexus = app(store.clone(), &oidc, false).await;
    let (cookie, csrf) = session(&nexus, &oidc).await;
    let token = oidc.jwt(|_| {});
    let mut sparse = parse_json(SPARSE_000006.as_bytes()).unwrap();
    let sparse_api = "/api/v1/reviews/dandisets/000006";
    assert_eq!(put(&nexus, sparse_api, &token, &sparse).await, 201);
    for invalid in [
        json!({"unknown":1}),
        json!({"hdf5":-1}),
        json!({"hdf5":9223372036854775808u64}),
    ] {
        sparse["assets_summary"]["encodings"] = invalid;
        assert_eq!(put(&nexus, sparse_api, &token, &sparse).await, 400);
    }
    let metrics =
        parse_json(br#"{"negative_zero":-0.0,"medium":1e+5,"scientific":1e+20}"#).unwrap();
    let mut r1 = review_fixture("000124");
    r1.doc["unique_metadata"] = metrics.clone();
    let mut bundle = audit_fixture();
    bundle.doc["unique_metadata"] = metrics;
    bundle.doc["unique_metadata"]["nested"] =
        json!([{"$serde_json::private::Number":"not-a-number"}]);
    let rid1 = id(&r1.doc);
    let pid = id(&bundle.doc);
    for (kind, path, key, upload) in [
        (
            &*REVIEWS,
            format!("/api/v1/reviews/reviews/{rid1}"),
            "review",
            &r1,
        ),
        (
            &*AUDITS,
            format!("/api/v1/audits/bundles/{pid}"),
            "manifest",
            &bundle,
        ),
    ] {
        let payload = wire(key, upload);
        assert_eq!(put(&nexus, &path, &token, &payload).await, 201);
        assert_eq!(put(&nexus, &path, &token, &payload).await, 200);
        let expected = canonical_json_bytes(&upload.doc).unwrap();
        let digest = sha256(&expected);
        let stored = store.entry(kind, &digest, false).await.unwrap().unwrap();
        let canonical = canonical_json_bytes(&stored.document).unwrap();
        assert_eq!(canonical, expected);
        assert_eq!(sha256(&canonical), digest);
        let canonical = String::from_utf8(canonical).unwrap();
        for literal in ["-0.0", "100000.0", "1e+20"] {
            assert!(canonical.contains(literal), "{canonical}");
        }
    }
    let r1_state = format!("/admin/reviews/reviews/{rid1}/state");
    let ds_api = "/api/v1/reviews/dandisets/000124";
    let ds_page = "/reviews/dandisets/000124";
    let mut m1 = metadata(json!({"visible_note":"Approved-M1"}));
    m1["dandiset_id"] = json!("000124");
    m1["name"] = json!("=1+1");
    // The review already created a placeholder Dandiset row, not metadata.
    assert_eq!(put(&nexus, ds_api, &token, &m1).await, 201);
    assert_eq!(put(&nexus, ds_api, &token, &m1).await, 200);
    let m1_sha = id(&m1);
    assert_eq!(
        form(
            &nexus,
            &r1_state,
            &cookie,
            &[("csrf", &csrf), ("action", "accept")]
        )
        .await
        .status(),
        303
    );
    assert_eq!(
        form(
            &nexus,
            &r1_state,
            &cookie,
            &[
                ("csrf", &csrf),
                ("action", "publish"),
                ("dandiset_meta_sha256", &m1_sha)
            ]
        )
        .await
        .status(),
        303
    );

    let mut r2 = review_fixture("000124");
    r2.doc["supersedes"] = json!(rid1);
    let literal = json!({"$serde_json::private::Number":"not-a-number"});
    r2.doc["unique_metadata"] = literal.clone();
    let rid2 = id(&r2.doc);
    let mut m2 = m1.clone();
    m2["name"] = json!("Private-M2");
    m2["unique_metadata"]["hidden_note"] = json!("Embargoed-M2");
    m2["unique_metadata"]["literal"] = literal.clone();
    m2["dandi_raw_metadata"] = literal.clone();
    assert_eq!(put(&nexus, ds_api, &token, &m2).await, 200);
    let m2_sha = id(&m2);

    let draft = json!({"schema_version":"1","feedback_id":"audit-draft","dandiset_id":"000124",
        "review_ids":[rid2],"quoted_finding_ids":[],"channel":"email","status":"drafted",
        "events":[{"at":"2026-01-01T00:00:00Z","status":"drafted","actor":"reviewer"}]});
    let feedback_api = "/api/v1/reviews/feedback/audit-draft";
    let wrong_id = "/api/v1/reviews/feedback/wrong-id";
    assert_eq!(put(&nexus, wrong_id, &token, &draft).await, 400);
    assert_eq!(
        put(&nexus, feedback_api, "invalid-token", &draft).await,
        401
    );
    assert_eq!(put(&nexus, feedback_api, &token, &draft).await, 201);
    assert_eq!(put(&nexus, feedback_api, &token, &draft).await, 200);
    assert!(store.entry(&REVIEWS, &rid2, false).await.unwrap().is_none());
    let review_api = format!("/api/v1/reviews/reviews/{rid2}");
    let mismatch_review = review_fixture("000125");
    let mismatch_id = id(&mismatch_review.doc);
    let mut mismatch = draft.clone();
    mismatch["feedback_id"] = json!("wrong-dandiset");
    mismatch["review_ids"] = json!([mismatch_id]);
    let mismatch_api = "/api/v1/reviews/feedback/wrong-dandiset";
    assert_eq!(put(&nexus, mismatch_api, &token, &mismatch).await, 201);
    assert_eq!(
        put(
            &nexus,
            &format!("/api/v1/reviews/reviews/{mismatch_id}"),
            &token,
            &wire("review", &mismatch_review)
        )
        .await,
        409
    );
    mismatch["feedback_id"] = json!("wrong-dandiset-after");
    mismatch["review_ids"] = json!([rid1]);
    mismatch["dandiset_id"] = json!("000125");
    assert_eq!(
        put(
            &nexus,
            "/api/v1/reviews/feedback/wrong-dandiset-after",
            &token,
            &mismatch
        )
        .await,
        409
    );

    let feedback_api_extended = "/api/v1/reviews/feedback/extension-regression";
    let mut extended = sent_feedback(&rid2);
    extended["feedback_id"] = json!("extension-regression");
    extended["dandiset_id"] = json!("000124");
    extended["status"] = json!("acknowledged");
    extended["extension_until"] = json!("2026-02-28T00:00:00Z");
    extended["extension_reason"] = json!("Time to review");
    extended["events"]
        .as_array_mut()
        .unwrap()
        .push(json!({"at":"2026-01-02T00:00:00Z","status":"acknowledged","actor":"reviewer"}));
    assert_eq!(
        put(&nexus, feedback_api_extended, &token, &extended).await,
        201
    );
    for deadline in [
        None,
        Some("2026-02-10T00:00:00Z"),
        Some("2026-03-31T00:00:00Z"),
    ] {
        let mut update = extended.clone();
        if let Some(deadline) = deadline {
            update["extension_until"] = json!(deadline);
        } else {
            update.as_object_mut().unwrap().remove("extension_until");
            update.as_object_mut().unwrap().remove("extension_reason");
        }
        assert_eq!(
            put(&nexus, feedback_api_extended, &token, &update).await,
            409
        );
    }
    let mut append = extended.clone();
    append["events"]
        .as_array_mut()
        .unwrap()
        .push(json!({"at":"2026-01-03T00:00:00Z","status":"acknowledged","actor":"reviewer"}));
    append["extension_until"] = json!("2026-02-10T00:00:00Z");
    assert_eq!(
        put(&nexus, feedback_api_extended, &token, &append).await,
        409
    );
    append["extension_until"] = json!("2026-03-31T00:00:00Z");
    assert_eq!(
        put(&nexus, feedback_api_extended, &token, &append).await,
        200
    );
    let mut rewritten = append.clone();
    rewritten["events"][0]["actor"] = json!("rewritten");
    assert!(
        put(&nexus, feedback_api_extended, &token, &rewritten)
            .await
            .is_client_error()
    );
    append["status"] = json!("declined");
    append.as_object_mut().unwrap().remove("extension_until");
    append.as_object_mut().unwrap().remove("extension_reason");
    append["events"]
        .as_array_mut()
        .unwrap()
        .push(json!({"at":"2026-01-04T00:00:00Z","status":"declined","actor":"reviewer"}));
    assert_eq!(
        put(&nexus, feedback_api_extended, &token, &append).await,
        200
    );
    assert_eq!(
        put(&nexus, &review_api, &token, &wire("review", &r2)).await,
        201
    );
    let dashboard = get(&nexus, "/admin", Some(&cookie)).await;
    assert_eq!(dashboard.status(), 200);
    assert!(text(dashboard).await.contains("not-a-number"));
    assert_eq!(
        store
            .entry(&REVIEWS, &rid2, false)
            .await
            .unwrap()
            .unwrap()
            .document["unique_metadata"],
        literal
    );
    assert_eq!(
        store
            .metadata(&REVIEWS, "000124", false)
            .await
            .unwrap()
            .unwrap()["dandi_raw_metadata"],
        literal
    );

    let public_m1 = text(get(&nexus, ds_page, None).await).await;
    assert!(public_m1.contains("Approved-M1"));
    assert!(!public_m1.contains("Embargoed-M2") && !public_m1.contains("Private-M2"));
    let raw = text(get(&nexus, "/reviews/data/results.tsv", None).await).await;
    assert!(raw.contains("\t=1+1\t"));
    assert!(!raw.contains("Private-M2"));
    let safe = get(&nexus, "/reviews/data/results.spreadsheet.tsv", None).await;
    assert_eq!(safe.status(), 200);
    assert_eq!(
        safe.headers()[header::CONTENT_DISPOSITION],
        "attachment; filename=\"results.spreadsheet.tsv\""
    );
    assert!(safe.headers().contains_key("x-nexus-export"));
    assert!(text(safe).await.contains("\t'=1+1\t"));

    let r2_state = format!("/admin/reviews/reviews/{rid2}/state");
    assert_eq!(
        form(
            &nexus,
            &r2_state,
            &cookie,
            &[("csrf", &csrf), ("action", "accept")]
        )
        .await
        .status(),
        303
    );
    let state = [
        ("csrf", csrf.as_str()),
        ("action", "publish"),
        ("dandiset_meta_sha256", m2_sha.as_str()),
    ];
    assert_eq!(form(&nexus, &r2_state, &cookie, &state).await.status(), 409);
    let override_attempt = |digest, reason| {
        [
            ("csrf", csrf.as_str()),
            ("action", "publish"),
            ("dandiset_meta_sha256", digest),
            ("override_hold", "true"),
            ("override_reason", reason),
        ]
    };
    assert_eq!(
        form(&nexus, &r2_state, &cookie, &override_attempt(&m2_sha, " "))
            .await
            .status(),
        409
    );
    assert_eq!(
        form(
            &nexus,
            &r2_state,
            &cookie,
            &override_attempt(&m1_sha, "reviewed for release")
        )
        .await
        .status(),
        409
    );
    assert_eq!(
        form(
            &nexus,
            &r2_state,
            &cookie,
            &override_attempt(&m2_sha, "reviewed for release")
        )
        .await
        .status(),
        303
    );
    assert!(
        text(get(&nexus, ds_page, None).await)
            .await
            .contains("Embargoed-M2")
    );
    assert_eq!(
        form(
            &nexus,
            &r2_state,
            &cookie,
            &[("csrf", &csrf), ("action", "unpublish")]
        )
        .await
        .status(),
        303
    );
    assert_eq!(text(get(&nexus, ds_page, None).await).await, public_m1);
    assert_eq!(
        text(get(&nexus, "/reviews/data/results.tsv", None).await).await,
        raw
    );
    assert_eq!(store.public_tracker(&REVIEWS, 1, 1).await.unwrap().len(), 1);
    assert!(
        text(get(&nexus, "/reviews", None).await)
            .await
            .contains("=1+1")
    );
    assert!(
        !text(get(&nexus, "/reviews?page=1", None).await)
            .await
            .contains("=1+1")
    );
    assert_eq!(get(&nexus, "/", None).await.status(), 200);

    let (new_issuer, new_provider) = mock_oidc().await;
    assert_ne!(oidc.issuer, new_issuer.issuer);
    let after_rotation = app(store.clone(), &new_issuer, false).await;
    assert_redirect(
        &get(&after_rotation, "/admin", Some(&cookie)).await,
        "/auth/login?next=%2Fadmin",
    );
    let (new_cookie, _) = session(&after_rotation, &new_issuer).await;
    assert_eq!(
        get(&after_rotation, "/admin", Some(&new_cookie))
            .await
            .status(),
        200
    );
    new_provider.abort();
    provider.abort();
    (rid1, pid)
}

#[tokio::test]
async fn audit_routes_memory() {
    audit_routes(Arc::new(MemoryStore::default())).await;
}

#[tokio::test]
async fn upload_json_budgets_reject_before_validation() {
    use nexus_core::{
        bundle::WIRE_LIMIT,
        json::{MAX_JSON_DEPTH, MAX_JSON_NODES, MAX_MANIFEST_BYTES},
    };
    let (oidc, provider) = mock_oidc().await;
    let store = Arc::new(MemoryStore::default());
    store
        .provision_principal("budgets", &oidc.issuer, "test-person")
        .await
        .unwrap();
    let nexus = app(store, &oidc, false).await;
    let token = oidc.jwt(|_| {});
    let path = format!("/api/v1/reviews/reviews/{}", "1".repeat(64));
    let send_raw = |path: &str| {
        request(Method::PUT, path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
    };
    let deep = format!(
        r#"{{"review":{{"unique_metadata":{}0{}}},"files":{{}}}}"#,
        "[".repeat(MAX_JSON_DEPTH),
        "]".repeat(MAX_JSON_DEPTH)
    );
    let wide = format!(
        r#"{{"review":{{"unique_metadata":[{}0]}},"files":{{}}}}"#,
        "0,".repeat(MAX_JSON_NODES)
    );
    assert!(wide.len() < 1024 * 1024);
    for (invalid, error) in [
        (deep, "JSON depth limit exceeded"),
        (wide, "JSON node limit exceeded"),
    ] {
        let rejected = send(&nexus, send_raw(&path), invalid).await;
        assert_eq!(rejected.status(), 400);
        assert_eq!(text(rejected).await, error);
    }
    let manifest = format!(
        r#"{{"review":{{"unique_metadata":"{}"}},"files":{{}}}}"#,
        "a".repeat(MAX_MANIFEST_BYTES)
    );
    assert_eq!(send(&nexus, send_raw(&path), manifest).await.status(), 413);
    assert_eq!(
        send(
            &nexus,
            send_raw(&path).header(header::CONTENT_LENGTH, WIRE_LIMIT + 1),
            "{}"
        )
        .await
        .status(),
        413
    );
    assert_eq!(
        send(&nexus, send_raw(&path), vec![b' '; WIRE_LIMIT + 1])
            .await
            .status(),
        413
    );
    provider.abort();
}

fn credential_cases(id: &str, principal: &str, expiry: Option<i64>) -> Token {
    Token {
        id: id.into(),
        principal_id: principal.into(),
        digest: "c".repeat(64),
        scopes: vec!["reviews:write".into()],
        subject_allowlist: None,
        track_scope: None,
        expires_at: expiry,
        revoked_at: None,
        last_used_at: None,
        managed_name: None,
        managed_output_path: None,
        managed_cleaned_at: None,
        managed_reader_gid: None,
    }
}

async fn stale_credentials(store: &dyn NexusStore) {
    let principal = store
        .provision_principal("offboarding-test", "test:issuer", "offboarding-test")
        .await
        .unwrap();
    let principal_id = principal.id.as_str();
    let actor = Credential::principal(principal_id);
    let token = "offboarding-token";
    store
        .create_token(actor, credential_cases(token, principal_id, None))
        .await
        .unwrap();
    let stale = Credential {
        token_id: Some(token),
        ..actor
    };
    store.revoke(actor, token, now()).await.unwrap();
    let fixture = review_fixture("000126");
    let rid = id(&fixture.doc);
    let review = || Package::Review(ReviewBundle::validate(&rid, fixture.clone()).unwrap());
    assert!(matches!(
        store.put(stale, &REVIEWS, review()).await,
        Err(StoreError::Unauthorized)
    ));
    assert!(store.put(actor, &REVIEWS, review()).await.unwrap());
    let mut bundle = audit_fixture();
    bundle.doc["title"] = json!("Pending offboarding regression bundle");
    let bundle_id = id(&bundle.doc);
    let package = || {
        Package::Audit(
            AuditBundle::validate_for_track(
                &AUDITS.audit_spec().unwrap(),
                &bundle_id,
                bundle.clone(),
            )
            .unwrap(),
        )
    };
    store.put(actor, &AUDITS, package()).await.unwrap();
    store
        .create_token(
            actor,
            credential_cases("expired-test", principal_id, Some(now())),
        )
        .await
        .unwrap();
    assert!(matches!(
        store
            .put_metadata(
                Credential {
                    token_id: Some("expired-test"),
                    ..actor
                },
                &REVIEWS,
                DandisetMetadata::validate("000123", metadata(json!({}))).unwrap(),
            )
            .await,
        Err(StoreError::Unauthorized)
    ));
    assert!(matches!(
        store
            .put_metadata(
                Credential {
                    token_expires_at: Some(now() - 1),
                    ..actor
                },
                &REVIEWS,
                DandisetMetadata::validate("000123", metadata(json!({}))).unwrap(),
            )
            .await,
        Err(StoreError::Unauthorized)
    ));
    let session_id = sha256(b"offboarding-session");
    let session_actor = Credential {
        session_id: Some(&session_id),
        ..actor
    };
    store
        .create_session(
            nexus_server::db::Session {
                id: session_id.clone(),
                principal_id: principal_id.to_owned(),
                csrf: "test".into(),
                reviewer: true,
                pilot: false,
                phemus_user: false,
                verified_email: None,
                expires_at: now() + 60,
            },
            now(),
        )
        .await
        .unwrap();
    let missing_session = sha256(b"missing");
    let session_actor_without_row = Credential {
        session_id: Some(&missing_session),
        ..actor
    };
    assert!(matches!(
        store
            .moderate(
                session_actor_without_row,
                &REVIEWS,
                &rid,
                Action::Accept,
                now(),
                PublicationApproval::default()
            )
            .await,
        Err(StoreError::Unauthorized)
    ));
    store
        .disable(session_actor, principal_id, now())
        .await
        .unwrap();
    let stale = actor;
    for (kind, id, action) in [
        (&*REVIEWS, &rid, Action::Accept),
        (&*AUDITS, &bundle_id, Action::Publish),
    ] {
        assert!(matches!(
            store
                .moderate(
                    stale,
                    kind,
                    id,
                    action,
                    now(),
                    PublicationApproval::default()
                )
                .await,
            Err(StoreError::Unauthorized)
        ));
    }
    assert_eq!(
        store
            .entry(&REVIEWS, &rid, false)
            .await
            .unwrap()
            .unwrap()
            .state,
        "pending"
    );
    assert!(
        store
            .entry(&AUDITS, &bundle_id, true)
            .await
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        store.put(stale, &AUDITS, package()).await,
        Err(StoreError::Unauthorized)
    ));
    let sent = sent_feedback(&rid);
    let (record, timers) = FeedbackRecord::validate(&sent, now()).unwrap();
    assert!(matches!(
        store
            .put_feedback(stale, &REVIEWS, record, timers, sent)
            .await,
        Err(StoreError::Unauthorized)
    ));
}

#[tokio::test]
async fn memory_rechecks_stale_credentials_inside_writes() {
    stale_credentials(&MemoryStore::default()).await;
}

#[test]
fn deployment_guide_requires_encrypted_upstream() {
    let guide = include_str!("../../../docs/deployment.md")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    for required in [
        "authenticated and encrypted",
        "unencrypted relay",
        "session cookies",
        "bearer tokens",
        "embargoed bundles",
        "certificate verification",
    ] {
        assert!(
            guide.contains(required),
            "missing ingress requirement: {required}"
        );
    }
    assert!(!guide.contains(concat!("wg", "-home")));
    assert!(!guide.contains("atlas"));
}

#[tokio::test]
async fn compression_and_rate_limiting_exclude_probes() {
    use nexus_server::web::RateLimit;

    let (oidc, _server) = mock_oidc().await;
    let nexus = app_with(
        Arc::new(MemoryStore::default()),
        &oidc,
        false,
        nexus_core::NexusConfig::default(),
        RateLimit::new(1, 2).unwrap(),
    )
    .await;
    for encoding in ["br", "gzip"] {
        let response = send(
            &nexus,
            request(Method::GET, "/style.css").header(header::ACCEPT_ENCODING, encoding),
            Body::empty(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_ENCODING], encoding);
    }
    assert_eq!(
        get(&nexus, "/", None).await.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    for probe in ["/healthz", "/readyz"] {
        assert_eq!(get(&nexus, probe, None).await.status(), StatusCode::OK);
    }
}

#[tokio::test]
async fn admin_rate_limit_precedes_login_gate() {
    let (oidc, _server) = mock_oidc().await;
    let login = app(Arc::new(MemoryStore::default()), &oidc, true).await;
    let (cookie, _) = session(&login, &oidc).await;
    // This store panics if a signed cookie reaches session or principal lookup.
    let nexus = app_with(
        Arc::new(highlights::FailingStore::default()),
        &oidc,
        true,
        Default::default(),
        nexus_server::web::RateLimit::new(1, 1).unwrap(),
    )
    .await;

    assert_redirect(
        &get(&nexus, "/admin/", None).await,
        "/auth/login?next=%2Fadmin%2F",
    );
    for (path, cookie) in [
        ("/admin/", None),
        ("/admin", Some(cookie.as_str())),
        ("/admin/sorrel?state=a&state=b", Some(cookie.as_str())),
    ] {
        let response = get(&nexus, path, cookie).await;
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS, "{path}");
        assert!(!response.headers().contains_key(header::LOCATION));
        assert!(!response.headers().contains_key(header::SET_COOKIE));
    }
}

#[tokio::test]
async fn browser_error_session_lookup_expires_at_request_deadline() {
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use std::time::Duration;

    let (oidc, _server) = mock_oidc().await;
    let login = app(Arc::new(MemoryStore::default()), &oidc, true).await;
    let (cookie, _) = session(&login, &oidc).await;
    // Keep the PostgreSQL handshake pending past the HTTP deadline.
    let db = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pool = PgPoolOptions::new()
        .acquire_timeout(Duration::from_secs(120))
        .connect_lazy_with(
            PgConnectOptions::new()
                .host("127.0.0.1")
                .port(db.local_addr().unwrap().port()),
        );
    let nexus = app(Arc::new(PgStore::from_pool(pool)), &oidc, true).await;

    tokio::time::pause();
    let start = tokio::time::Instant::now();
    let response = tokio::time::timeout(
        Duration::from_secs(91),
        get(&nexus, "/fonts/missing.woff2", Some(&cookie)),
    )
    .await
    .expect("error formatter must not wait for the session query past the request timeout");
    assert!(start.elapsed() >= Duration::from_secs(90));
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_strict_html(&response);
    assert!(text(response).await.contains("<h1>Not Found</h1>"));
}

#[tokio::test]
async fn rate_limited_public_live_responses_keep_allowlisted_cors() {
    let (oidc, _server) = mock_oidc().await;
    let nexus = app_with(
        Arc::new(MemoryStore::default()),
        &oidc,
        false,
        Default::default(),
        nexus_server::web::RateLimit::new(1, 1).unwrap(),
    )
    .await;
    assert_eq!(
        get(&nexus, "/style.css", None).await.status(),
        StatusCode::OK
    );

    let allowed = nexus_core::ALLOWED_HIGHLIGHTS_ORIGINS[0];
    for (origin, expected) in [(allowed, Some(allowed)), ("https://denied.example", None)] {
        let response = send(
            &nexus,
            request(Method::GET, "/api/public/v1/values").header(header::ORIGIN, origin),
            Body::empty(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        let headers = response.headers();
        let origin = headers.get(header::ACCESS_CONTROL_ALLOW_ORIGIN);
        assert_eq!(origin.map(|value| value.to_str().unwrap()), expected);
        if expected.is_some() {
            assert!(
                headers
                    .get_all(header::VARY)
                    .iter()
                    .any(|value| value == "Origin")
            );
        }
    }
}

async fn custom_tracks(store: Arc<dyn NexusStore>) {
    use nexus_core::{NexusConfig, TrackKind};
    let (oidc, _provider) = mock_oidc().await;
    let open = track("open-review", TrackKind::Dandi, true);
    let quiet = track("quiet-review", TrackKind::Dandi, false);
    let mut disabled = track("disabled-review", TrackKind::Dandi, true);
    disabled.enabled = false;
    let mut audit = track("quality-check", TrackKind::Audit, false);
    audit.required_files = vec!["manifest.json".into(), "report.md".into()];
    audit.metric_tables = vec!["custom.csv".into(), "custom.json".into()];
    let mut config = NexusConfig {
        tracks: vec![open.clone(), quiet.clone(), disabled, audit],
        ..Default::default()
    };
    config.site.token_prefix = "quality_".into();
    config.site.title = "Evidence journal".into();
    config.site.org_name = "Methods & Results".into();
    config.site.public_origin = "https://nexus.example.org".into();
    config.site.cname = Some("nexus.example.org".into());
    config.site.method_intro = Some("Protocol for reproducible evidence".into());
    let app = configured_app(store.clone(), &oidc, false, config, Default::default()).await;
    let nexus = nexus_server::web::router(app.clone());
    let (cookie, csrf) = session(&nexus, &oidc).await;
    let response = form(
        &nexus,
        "/admin/tokens",
        &cookie,
        &[
            ("csrf", &csrf),
            ("track_scope", "open-review"),
            ("allowlist", "000123"),
        ],
    )
    .await;
    assert_eq!(response.status(), 200);
    let token = hidden(&text(response).await, "id=\"new-token\">", '<');
    let token_id = token
        .strip_prefix("quality_")
        .unwrap()
        .split_once('_')
        .unwrap()
        .0;
    let stored = store.token(token_id).await.unwrap().unwrap();
    let credential = Credential {
        token_id: Some(token_id),
        ..Credential::principal(&stored.principal_id)
    };
    let review = review_fixture("000123");
    let rid = id(&review.doc);
    let wire = wire("review", &review);
    let open_api = format!("/api/v1/open-review/reviews/{rid}");
    let quiet_api = format!("/api/v1/quiet-review/reviews/{rid}");
    assert!(matches!(
        store
            .put(
                credential,
                &quiet,
                Package::Review(ReviewBundle::validate(&rid, review.clone()).unwrap())
            )
            .await,
        Err(StoreError::Forbidden)
    ));
    assert_eq!(put(&nexus, &quiet_api, &token, &wire).await, 403);
    assert_eq!(put(&nexus, &open_api, &token, &wire).await, 201);
    assert!(store.entry(&quiet, &rid, false).await.unwrap().is_none());
    let unrestricted = oidc.jwt(|_| {});
    assert_eq!(put(&nexus, &quiet_api, &unrestricted, &wire).await, 201);
    for path in [
        "/disabled-review",
        "/reviews",
        "/quiet-review/schema/feedback-1.json",
    ] {
        assert_eq!(get(&nexus, path, None).await.status(), 404);
    }
    assert_eq!(
        get(&nexus, "/open-review/schema/feedback-1.json", None)
            .await
            .status(),
        200
    );
    assert_eq!(
        put(
            &nexus,
            "/api/v1/quiet-review/feedback/contact-1",
            &unrestricted,
            &sent_feedback(&rid)
        )
        .await,
        404
    );
    assert_eq!(
        form(
            &nexus,
            "/admin/quiet-review/feedback",
            &cookie,
            &[("csrf", &csrf), ("record", "{}")]
        )
        .await
        .status(),
        404
    );
    for action in ["accept", "publish"] {
        assert_eq!(
            form(
                &nexus,
                &format!("/admin/quiet-review/reviews/{rid}/state"),
                &cookie,
                &[("csrf", &csrf), ("action", action)]
            )
            .await
            .status(),
            303
        );
    }
    assert_eq!(
        get(&nexus, "/quiet-review/subjects/000123", None)
            .await
            .status(),
        200
    );
    assert!(store.entry(&open, &rid, true).await.unwrap().is_none());
    assert!(
        store
            .public_results(&open, None, 0)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store.public_results(&quiet, None, 0).await.unwrap().len(),
        2
    );
    let sorted = text(get(&nexus, "/quiet-review?q=.NWB&status=OK&sort=units", None).await).await;
    assert!(sorted.find("two.nwb").unwrap() < sorted.find("one.nwb").unwrap());
    let search = text(get(&nexus, "/quiet-review?q=one.nwb&status=ok", None).await).await;
    assert!(search.contains("one.nwb") && !search.contains("two.nwb"));
    let filtered = text(get(&nexus, "/quiet-review?q=one&status=refused", None).await).await;
    assert!(!filtered.contains("one.nwb"));
    let mut bundle = audit_fixture();
    let path = format!("/api/v1/quality-check/bundles/{}", id(&bundle.doc));
    assert_eq!(
        put(
            &nexus,
            &path,
            &unrestricted,
            &common::wire("manifest", &bundle)
        )
        .await,
        400
    );
    let csv = b"metric,value\nquality,1\n".to_vec();
    bundle.doc["files"].as_array_mut().unwrap().insert(0, json!({
        "path": "custom.csv", "sha256": sha256(&csv), "size_bytes": csv.len(), "kind": "metrics_csv"
    }));
    let metrics = br#"[{"metric":"signal","value":42}]"#.to_vec();
    bundle.doc["files"].as_array_mut().unwrap().insert(1, json!({
        "path": "custom.json", "sha256": sha256(&metrics), "size_bytes": metrics.len(), "kind": "metrics_json"
    }));
    let csv_sha = sha256(&csv);
    bundle.files.insert("custom.csv".into(), csv.clone());
    bundle.files.insert("custom.json".into(), metrics);
    let path = format!("/api/v1/quality-check/bundles/{}", id(&bundle.doc));
    assert_eq!(
        put(
            &nexus,
            &path,
            &unrestricted,
            &common::wire("manifest", &bundle)
        )
        .await,
        201
    );
    let receipt = send(
        &nexus,
        request(Method::GET, &path).header(header::AUTHORIZATION, format!("Bearer {unrestricted}")),
        Body::empty(),
    )
    .await;
    assert_eq!(receipt.status(), 200);
    assert_eq!(
        parse_json(text(receipt).await.as_bytes()).unwrap()["bundle_id"],
        id(&bundle.doc)
    );
    let audit_id = id(&bundle.doc);
    let audit_page = format!("/quality-check/bundles/{audit_id}");
    let review_page = format!("/quiet-review/reviews/{rid}");
    assert_eq!(
        get(&nexus, &format!("{audit_page}/citation.cff"), None)
            .await
            .status(),
        404
    );
    assert_eq!(
        form(
            &nexus,
            &format!("/admin/quality-check/bundles/{audit_id}/publish"),
            &cookie,
            &[("csrf", &csrf), ("action", "publish")]
        )
        .await
        .status(),
        303
    );
    let detail = text(get(&nexus, &audit_page, None).await).await;
    for cell in [
        "<td>quality</td><td>1</td>",
        "<td>signal</td><td>42</td>",
        "Raw canonical JSON",
    ] {
        assert!(detail.contains(cell), "{cell}");
    }
    assert!(
        text(
            get(
                &nexus,
                "/quality-check?q=FIXTURE&status=published&sort=title",
                None
            )
            .await
        )
        .await
        .contains("Audit fixture")
    );
    assert!(
        !text(get(&nexus, "/quality-check?q=absent&status=published", None).await)
            .await
            .contains("Audit fixture")
    );
    for path in ["/sitemap.xml", "/feed.xml", "/llms.txt"] {
        let document = text(get(&nexus, path, None).await).await;
        assert!(document.contains(&format!("https://nexus.example.org{review_page}")));
        assert!(document.contains(&audit_page));
        assert!(!document.contains("/open-review/reviews/"));
        assert!(!document.contains("/disabled-review"));
    }
    let atom = text(get(&nexus, "/quality-check/feed.xml", None).await).await;
    assert!(
        atom.contains("Methods &amp; Results")
            && atom.contains(&audit_page)
            && !atom.contains(&review_page)
    );
    assert!(
        text(get(&nexus, "/quality-check/rss.xml", None).await)
            .await
            .contains(&audit_page)
    );
    assert!(
        text(get(&nexus, "/method", None).await)
            .await
            .contains("Protocol for reproducible evidence")
    );
    for prefix in [&audit_page, &review_page] {
        for (suffix, marker) in [("cff", "cff-version: 1.2.0"), ("bib", "@misc{")] {
            let response = get(&nexus, &format!("{prefix}/citation.{suffix}"), None).await;
            assert_eq!(
                response.headers()[header::CONTENT_TYPE],
                "text/plain; charset=utf-8"
            );
            let contents = text(response).await;
            assert!(contents.contains(marker) && contents.contains(prefix));
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let app = nexus_server::web::App::new_static(store, app.config().clone()).unwrap();
    let static_router = nexus_server::web::router(app.clone());
    assert_eq!(get(&static_router, "/auth/login", None).await.status(), 404);
    let summary = nexus_server::export::render_static_site(&app, dir.path())
        .await
        .unwrap();
    assert_eq!(summary.tracks, 3);
    assert!(summary.files_written > 30);
    let read = |path: &str| {
        std::fs::read(dir.path().join(path)).unwrap_or_else(|err| panic!("{path}: {err}"))
    };
    assert_eq!(read("CNAME"), b"nexus.example.org\n");
    assert_eq!(read(&format!("quality-check/artifacts/{csv_sha}")), csv);
    for path in [
        "index.html",
        "method/index.html",
        "quiet-review/index.html",
        "open-review/method/index.html",
        "quiet-review/dandisets/000123/index.html",
        "quiet-review/subjects/000123/index.html",
        &format!("{}/index.html", &review_page[1..]),
        &format!("{}/index.html", &audit_page[1..]),
    ] {
        let contents = String::from_utf8(read(path)).unwrap();
        assert!(
            contents.contains("Evidence journal") && contents.contains("Content-Security-Policy")
        );
        for forbidden in [
            "href=\"/admin",
            "href=\"/auth/",
            "<script",
            "class=\"filters\"",
        ] {
            assert!(!contents.contains(forbidden), "{path} contains {forbidden}");
        }
    }
    for path in [
        "style.css",
        "favicon.svg",
        "fonts/ibm-plex-mono-medium.woff2",
        "feed.xml",
        "robots.txt",
        "sitemap.xml",
        "llms.txt",
        "quality-check/feed.xml",
        "quality-check/rss.xml",
        "quiet-review/feed.xml",
        "quiet-review/rss.xml",
        "quiet-review/data/results.tsv",
        "quiet-review/data/results.spreadsheet.tsv",
        "quiet-review/data/impact.json",
        "quiet-review/schema/review-1.json",
        "quiet-review/schema/dandiset-1.json",
        "open-review/schema/feedback-1.json",
        &format!("{}/citation.cff", &audit_page[1..]),
        &format!("{}/citation.bib", &audit_page[1..]),
        &format!("{}/citation.cff", &review_page[1..]),
        &format!("{}/citation.bib", &review_page[1..]),
    ] {
        assert!(!read(path).is_empty(), "{path}");
    }
    for (name, data) in &review.files {
        assert_eq!(
            &read(&format!("quiet-review/artifacts/{}", sha256(data))),
            data,
            "{name}"
        );
    }
    assert!(
        !dir.path()
            .join(format!("open-review/reviews/{rid}"))
            .exists()
    );
    assert!(!dir.path().join("disabled-review").exists());
    assert!(
        nexus_server::export::render_static_site(&app, dir.path())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn custom_tracks_memory() {
    custom_tracks(Arc::new(MemoryStore::default())).await;
}

#[tokio::test]
async fn memory_store_roundtrip() {
    store_roundtrip(Arc::new(MemoryStore::default())).await;
}

#[tokio::test]
#[ignore = "requires a fresh disposable PostgreSQL database in NEXUS_TEST_DATABASE_URL"]
async fn postgres_migration_and_roundtrip() {
    use sqlx::migrate::Migrate;

    let url = std::env::var("NEXUS_TEST_DATABASE_URL").unwrap();
    let store = Arc::new(PgStore::connect(&url).await.unwrap());
    let migrations = sqlx::migrate!("../../migrations");
    let mut connection = store.pool.acquire().await.unwrap();
    connection.ensure_migrations_table().await.unwrap();
    connection
        .apply(migrations.iter().next().unwrap())
        .await
        .unwrap();
    drop(connection);
    assert!(store.ready().await.is_err());
    store.migrate().await.unwrap();
    store.ready().await.unwrap();
    store.migrate().await.unwrap();
    store_roundtrip(store.clone()).await;
    let scores = store.public_impact(&REVIEWS).await.unwrap();
    assert_eq!(scores["assets_reviewed"], 2);
    assert_eq!(scores["pct_good_rp_contaminated"].as_f64(), Some(20.0));
    assert_eq!(scores["pct_good_rp_screened"].as_f64(), Some(7.0));
    assert_eq!(scores["n_feedback_sent"], 1);
    postgres_audit(&store).await;
    custom_tracks(store.clone()).await;
    #[cfg(target_os = "linux")]
    managed_workload_tokens(store).await;
}

#[tokio::test]
#[ignore = "requires a fresh disposable PostgreSQL database in NEXUS_TEST_DATABASE_URL"]
async fn postgres_reconciliation_detects_loss_of_lock_session() {
    let url = std::env::var("NEXUS_TEST_DATABASE_URL").unwrap();
    let store = PgStore::connect(&url).await.unwrap();
    store.migrate().await.unwrap();
    let mut session = store.begin_token_reconciliation().await.unwrap();
    assert!(session.pending_managed_tokens().await.unwrap().is_empty());
    let killed: bool = sqlx::query_scalar(
        "SELECT pg_terminate_backend(pid, 5000) FROM pg_locks
         WHERE locktype = 'advisory' AND granted AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
           AND objsubid = 1 AND classid = $1::bigint::oid AND objid = $2::bigint::oid",
    )
    .bind(0x6e78_7774_i64)
    .bind(0x7265_636f_i64)
    .fetch_one(&store.pool)
    .await
    .unwrap();
    assert!(killed);
    assert!(session.pending_managed_tokens().await.is_err());
    store.ready().await.unwrap();
}

#[cfg(target_os = "linux")]
async fn pending_managed_tokens(store: &dyn NexusStore) -> Vec<Token> {
    store
        .begin_token_reconciliation()
        .await
        .unwrap()
        .pending_managed_tokens()
        .await
        .unwrap()
}

#[cfg(target_os = "linux")]
fn workload_config() -> nexus_core::NexusConfig {
    let mut audits = AUDITS.clone();
    audits.id = "workload-audit".into();
    let mut reviews = REVIEWS.clone();
    reviews.id = "workload-review".into();
    let mut disabled = reviews.clone();
    disabled.id = "workload-disabled".into();
    disabled.enabled = false;
    let mut config = nexus_core::NexusConfig {
        tracks: vec![audits, reviews, disabled],
        ..Default::default()
    };
    config.site.token_prefix = "work_".into();
    config.auth.admin_subjects = vec!["workload:processor".into()];
    config
}

#[cfg(target_os = "linux")]
fn workload_declaration(path: std::path::PathBuf) -> nexus_server::reconcile::ManagedTokenSpec {
    nexus_server::reconcile::ManagedTokenSpec {
        name: "processor".into(),
        tracks: vec!["workload-audit".into(), "workload-audit".into()],
        scope: None,
        subjects: vec![],
        ttl_days: 1,
        rotate_before_days: None,
        output_path: path,
        group: None,
        mode: Some("0400".into()),
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn managed_workload_tokens_memory() {
    managed_workload_tokens(Arc::new(MemoryStore::default())).await;
}

#[cfg(target_os = "linux")]
async fn managed_workload_tokens(store: Arc<dyn NexusStore>) {
    use nexus_server::reconcile::{ReconcileSpec, WORKLOAD_PRINCIPAL_ISSUER, reconcile};
    use std::{
        fs,
        os::unix::fs::{MetadataExt, PermissionsExt},
    };

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let path = root.join("new/nested/token");
    let config = workload_config();
    let mut spec = ReconcileSpec {
        tokens: vec![workload_declaration(path.clone())],
    };
    let (oidc, _provider) = mock_oidc().await;
    let router = app_with(
        store.clone(),
        &oidc,
        false,
        config.clone(),
        Default::default(),
    )
    .await;
    let (cookie, csrf) = session(&router, &oidc).await;
    let response = form(&router, "/admin/tokens", &cookie, &[("csrf", &csrf)]).await;
    assert_eq!(response.status(), 200);
    let human = hidden(&text(response).await, "id=\"new-token\">", '<');
    let expected_prefix = config.site.token_prefix.as_str();
    let read_token = |path: &std::path::Path| fs::read_to_string(path).unwrap();
    let token_id = |raw: &str| {
        raw.strip_prefix(expected_prefix)
            .unwrap()
            .split_once('_')
            .unwrap()
            .0
            .to_owned()
    };
    assert!(
        store
            .token(&token_id(&human))
            .await
            .unwrap()
            .unwrap()
            .managed_name
            .is_none()
    );
    store
        .begin_token_reconciliation()
        .await
        .unwrap()
        .revoke_managed_token(&token_id(&human), "processor", now(), false)
        .await
        .unwrap();

    let (first_pass, second_pass) = tokio::join!(
        reconcile(&*store, &config, &spec),
        reconcile(&*store, &config, &spec)
    );
    let (first_pass, second_pass) = (first_pass.unwrap(), second_pass.unwrap());
    assert_eq!(first_pass.minted + second_pass.minted, 1);
    assert_eq!(first_pass.kept + second_pass.kept, 1);
    let first = read_token(&path);
    assert!(!first.ends_with('\n'));
    let first_id = token_id(&first);
    let first_stat = fs::metadata(&path).unwrap();
    assert_eq!(first_stat.mode() & 0o777, 0o400);
    assert_eq!(first_stat.gid(), rustix::process::getegid().as_raw());
    assert_eq!(
        fs::metadata(path.parent().unwrap()).unwrap().mode() & 0o777,
        0o711
    );
    let rows = pending_managed_tokens(&*store).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, first_id);
    assert_eq!(rows[0].track_scope.as_ref().unwrap(), &["workload-audit"]);
    assert!(rows[0].subject_allowlist.is_none());
    let principal = store
        .principal(&rows[0].principal_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(principal.issuer, WORKLOAD_PRINCIPAL_ISSUER);
    assert_eq!(principal.subject, "workload:processor");
    // Even a signed session pointing at this principal, with the reviewer bit
    // and the subject on the admin allowlist, must not authorize browser routes.
    let cookie_value = cookie.split_once('=').unwrap().1;
    let session_id = sha256(cookie_value.split_once('.').unwrap().0.as_bytes());
    let mut workload_session = store.session(&session_id).await.unwrap().unwrap();
    store.delete_session(&session_id).await.unwrap();
    workload_session.principal_id = principal.id;
    workload_session.reviewer = true;
    store.create_session(workload_session, now()).await.unwrap();
    assert_redirect(
        &get(&router, "/admin", Some(&cookie)).await,
        "/auth/login?next=%2Fadmin",
    );
    assert_redirect(
        &get(&router, "/admin/tokens", Some(&cookie)).await,
        "/auth/login?next=%2Fadmin%2Ftokens",
    );
    assert_eq!(whoami(&router, &first).await.status(), 200);
    let audit = audit_fixture();
    let audit_path = format!("/api/v1/workload-audit/bundles/{}", id(&audit.doc));
    assert_eq!(
        put(&router, &audit_path, &first, &wire("manifest", &audit)).await,
        201
    );
    let review = review_fixture("000123");
    let review_path = format!("/api/v1/workload-review/reviews/{}", id(&review.doc));
    let review_wire = wire("review", &review);
    assert_eq!(put(&router, &review_path, &first, &review_wire).await, 403);
    for (method, route) in [
        (Method::GET, "/admin".into()),
        (Method::GET, "/admin/tokens".into()),
        (Method::POST, "/admin/tokens".into()),
        (Method::POST, format!("/admin/tokens/{first_id}/revoke")),
    ] {
        assert_eq!(
            send(
                &router,
                request(method, &route)
                    .header(header::AUTHORIZATION, format!("Bearer {first}"))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded"),
                ""
            )
            .await
            .status(),
            403
        );
    }

    let orphan = root.join("old-output");
    fs::write(&orphan, "not a Nexus credential").unwrap();
    fs::set_permissions(&orphan, fs::Permissions::from_mode(0o600)).unwrap();
    let mut stray = rows[0].clone();
    stray.id = "stray-workload-token".into();
    stray.managed_output_path = Some(orphan.to_str().unwrap().into());
    store
        .begin_token_reconciliation()
        .await
        .unwrap()
        .create_managed_token(stray.clone())
        .await
        .unwrap();
    let no_op = reconcile(&*store, &config, &spec).await.unwrap();
    assert_eq!((no_op.kept, no_op.revoked), (1, 1));
    assert_eq!(read_token(&orphan), "not a Nexus credential");
    assert!(
        store
            .token(&stray.id)
            .await
            .unwrap()
            .unwrap()
            .managed_cleaned_at
            .is_some()
    );
    let unchanged = fs::metadata(&path).unwrap();
    assert_eq!(unchanged.ino(), first_stat.ino());
    assert_eq!(
        unchanged.modified().unwrap(),
        first_stat.modified().unwrap()
    );
    // Fix permissions through the existing descriptor without rotating.
    spec.tokens[0].mode = None;
    assert_eq!(reconcile(&*store, &config, &spec).await.unwrap().kept, 1);
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o440);
    assert!(read_token(&path) == first);

    let mut previous = first;
    if let Some(group) = rustix::process::getgroups()
        .unwrap()
        .into_iter()
        .find(|gid| *gid != rustix::process::getegid())
    {
        rustix::fs::fchown(fs::File::open(&path).unwrap(), None, Some(group)).unwrap();
        let pass = reconcile(&*store, &config, &spec).await.unwrap();
        assert_eq!((pass.minted, pass.revoked), (1, 1));
        assert_eq!(whoami(&router, &previous).await.status(), 401);
        previous = read_token(&path);
        assert_eq!(whoami(&router, &previous).await.status(), 200);
        assert_eq!(
            fs::metadata(&path).unwrap().gid(),
            rustix::process::getegid().as_raw()
        );
    }

    spec.tokens[0].mode = Some("0400".into());
    let pass = reconcile(&*store, &config, &spec).await.unwrap();
    assert_eq!((pass.minted, pass.revoked), (1, 1));
    let narrowed = read_token(&path);
    assert_eq!(whoami(&router, &previous).await.status(), 401);
    assert_eq!(whoami(&router, &narrowed).await.status(), 200);
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o400);

    // Changing the rotation window crosses the original token's one-day expiry threshold.
    spec.tokens[0].ttl_days = 3;
    spec.tokens[0].rotate_before_days = Some(1);
    assert_eq!(reconcile(&*store, &config, &spec).await.unwrap().minted, 1);
    let second = read_token(&path);
    assert_eq!(whoami(&router, &narrowed).await.status(), 401);
    assert_eq!(whoami(&router, &second).await.status(), 200);

    // Drift rotates a still-healthy token and replaces its access policy.
    spec.tokens[0].tracks = vec!["workload-review".into()];
    spec.tokens[0].subjects = vec!["000123".into(), "000123".into()];
    assert_eq!(reconcile(&*store, &config, &spec).await.unwrap().minted, 1);
    let third = read_token(&path);
    assert_eq!(whoami(&router, &second).await.status(), 401);
    assert_eq!(put(&router, &review_path, &third, &review_wire).await, 201);
    let denied = review_fixture("000124");
    let denied_path = format!("/api/v1/workload-review/reviews/{}", id(&denied.doc));
    assert_eq!(
        put(&router, &denied_path, &third, &wire("review", &denied)).await,
        403
    );

    let blocked = root.join("blocked");
    fs::create_dir(&blocked).unwrap();
    // A directory at the output fails cutover; an unwritable parent fails
    // after insertion, exercising rollback of the replacement row as well.
    spec.tokens[0].output_path = blocked.clone();
    assert!(reconcile(&*store, &config, &spec).await.is_err());
    // SAFETY: geteuid has no arguments or side effects.
    if unsafe { libc::geteuid() } != 0 {
        let lock = blocked.join(".nexus-reconcile.lock");
        fs::write(&lock, "").unwrap();
        fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o500)).unwrap();
        spec.tokens[0].output_path = blocked.join("credential");
        let failed = reconcile(&*store, &config, &spec).await;
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(format!("{:#}", failed.unwrap_err()).contains("create temporary credential file"));
        assert_eq!(fs::read_dir(&blocked).unwrap().count(), 1);
        let rows = store.tokens(&rows[0].principal_id).await.unwrap();
        let failed = rows
            .iter()
            .find(|row| row.managed_output_path.as_deref() == spec.tokens[0].output_path.to_str())
            .unwrap();
        assert!(failed.revoked_at.is_some() && failed.managed_cleaned_at.is_none());
        spec.tokens[0].output_path = path.clone();
        assert_eq!(reconcile(&*store, &config, &spec).await.unwrap().kept, 1);
        assert!(
            store
                .token(&failed.id)
                .await
                .unwrap()
                .unwrap()
                .managed_cleaned_at
                .is_some()
        );
    }
    assert_eq!(whoami(&router, &third).await.status(), 200);
    let active = pending_managed_tokens(&*store).await;
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].id, token_id(&third));

    // Moving removes the former file; reassigning a path must not remove it.
    let moved = root.join("moved");
    spec.tokens[0].output_path = moved.clone();
    assert_eq!(reconcile(&*store, &config, &spec).await.unwrap().revoked, 1);
    assert!(!path.exists());
    assert_eq!(whoami(&router, &third).await.status(), 401);
    let fourth = read_token(&moved);
    spec.tokens[0].name = "successor".into();
    assert_eq!(reconcile(&*store, &config, &spec).await.unwrap().revoked, 1);
    let last = read_token(&moved);
    assert_eq!(whoami(&router, &fourth).await.status(), 401);
    assert_eq!(whoami(&router, &last).await.status(), 200);
    spec.tokens.clear();
    assert_eq!(reconcile(&*store, &config, &spec).await.unwrap().revoked, 1);
    assert!(!moved.exists());
    assert!(pending_managed_tokens(&*store).await.is_empty());
    assert_eq!(whoami(&router, &last).await.status(), 401);
    assert_eq!(whoami(&router, &human).await.status(), 200);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn invalid_workload_declarations_do_not_mutate_state() {
    use nexus_server::reconcile::{
        ManagedTokenSpec, ReconcileSpec, WORKLOAD_PRINCIPAL_ISSUER, reconcile,
    };

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let config = workload_config();
    let store = MemoryStore::default();
    let good = workload_declaration(root.join("new/good"));
    let mut invalid = workload_declaration(root.join("bad"));
    invalid.name = "independent".into();
    let mut removed = workload_declaration(root.join("removed"));
    removed.name = "removed".into();
    reconcile(
        &store,
        &config,
        &ReconcileSpec {
            tokens: vec![removed.clone()],
        },
    )
    .await
    .unwrap();
    let original = pending_managed_tokens(&store).await.pop().unwrap();
    let cases: &[fn(&mut ManagedTokenSpec)] = &[
        |t| t.name = ".invalid".into(),
        |t| t.name = "x".repeat(65),
        |t| t.name = "processor".into(),
        |t| t.tracks = vec!["unknown".into()],
        |t| t.tracks = vec!["workload-disabled".into()],
        |t| t.tracks.clear(),
        |t| t.tracks = vec!["workload-audit".into(); 257],
        |t| t.subjects = vec!["bad/subject".into()],
        |t| t.ttl_days = 0,
        |t| t.ttl_days = 366,
        |t| t.rotate_before_days = Some(0),
        |t| t.rotate_before_days = Some(t.ttl_days),
        |t| t.output_path = "/nix/store/forbidden".into(),
        |t| t.output_path = "relative".into(),
        |t| t.output_path.set_file_name("../parent"),
        |t| t.output_path.set_file_name("new/./good"),
        |t| t.output_path.set_file_name("new"),
        |t| t.mode = Some("0644".into()),
        |t| t.scope = Some("other:write".into()),
        |t| t.group = Some("nexus-nonexistent-test-group-7ac0899".into()),
    ];
    for edit in cases {
        let mut entry = invalid.clone();
        edit(&mut entry);
        assert!(
            reconcile(
                &store,
                &config,
                &ReconcileSpec {
                    tokens: vec![good.clone(), entry]
                }
            )
            .await
            .is_err()
        );
    }
    let mut invalid_config = config.clone();
    invalid_config.site.token_prefix.clear();
    assert!(
        reconcile(
            &store,
            &invalid_config,
            &ReconcileSpec {
                tokens: vec![good.clone()]
            }
        )
        .await
        .is_err()
    );
    assert!(
        store
            .principal_by_subject(WORKLOAD_PRINCIPAL_ISSUER, "workload:processor")
            .await
            .unwrap()
            .is_none()
    );
    let rows = pending_managed_tokens(&store).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, original.id);
    assert!(rows[0].revoked_at.is_none());
    assert!(removed.output_path.is_file());
    assert!(!root.join("new").exists());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn workload_runtime_failures_do_not_block_independent_work() {
    use nexus_server::reconcile::{ReconcileSpec, WORKLOAD_PRINCIPAL_ISSUER, reconcile};
    use std::{fs, os::unix::fs::symlink};

    for (output, expected) in [
        ("linked-dir/token", "without following symlinks"),
        ("symlink", "singly linked regular file"),
        ("hardlink", "singly linked regular file"),
        ("disabled/token", "workload:independent is disabled"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let config = workload_config();
        let store = MemoryStore::default();
        symlink(&root, root.join("linked-dir")).unwrap();
        symlink(root.join("missing"), root.join("symlink")).unwrap();
        fs::write(root.join("regular"), "original").unwrap();
        fs::hard_link(root.join("regular"), root.join("hardlink")).unwrap();
        let mut removed = workload_declaration(root.join("removed"));
        removed.name = "removed".into();
        let mut spec = ReconcileSpec {
            tokens: vec![removed.clone()],
        };
        reconcile(&store, &config, &spec).await.unwrap();
        let retired = pending_managed_tokens(&store).await.pop().unwrap();
        let disabled = output == "disabled/token";
        if disabled {
            let admin = store
                .provision_principal("operator", "test:issuer", "operator")
                .await
                .unwrap();
            let principal = store
                .provision_principal(
                    "disabled",
                    WORKLOAD_PRINCIPAL_ISSUER,
                    "workload:independent",
                )
                .await
                .unwrap();
            store
                .disable(Credential::principal(&admin.id), &principal.id, now())
                .await
                .unwrap();
        }
        let mut invalid = workload_declaration(root.join(output));
        invalid.name = "independent".into();
        let good = workload_declaration(root.join("good"));
        spec.tokens = vec![invalid, good.clone()];
        let error = reconcile(&store, &config, &spec).await.unwrap_err();
        assert!(error.to_string().contains(expected), "{error:#}");
        let principal = store
            .principal_by_subject(WORKLOAD_PRINCIPAL_ISSUER, "workload:independent")
            .await
            .unwrap();
        if disabled {
            let principal = principal.unwrap();
            assert!(principal.disabled_at.is_some());
            assert!(store.tokens(&principal.id).await.unwrap().is_empty());
        } else {
            assert!(principal.is_none());
        }
        let rows = pending_managed_tokens(&store).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].managed_name.as_deref(), Some(good.name.as_str()));
        assert!(rows[0].revoked_at.is_none() && good.output_path.is_file());
        let row = store.token(&retired.id).await.unwrap().unwrap();
        assert!(row.revoked_at.is_some() && row.managed_cleaned_at.is_some());
        assert!(!removed.output_path.exists());
        assert!(!root.join("token").exists());
        assert!(!root.join("disabled").exists());
        assert!(!root.join("missing").exists());
        assert!(
            fs::symlink_metadata(root.join("symlink"))
                .unwrap()
                .is_symlink()
        );
        assert_eq!(
            fs::read_to_string(root.join("hardlink")).unwrap(),
            "original"
        );
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn workload_rotation_window_ttl_and_builtin_tracks() {
    use nexus_server::reconcile::{ReconcileSpec, WORKLOAD_PRINCIPAL_ISSUER, reconcile};
    use std::fs;

    let root = tempfile::tempdir().unwrap();
    let path = root.path().canonicalize().unwrap().join("token");
    let store = MemoryStore::default();
    let config = nexus_core::NexusConfig::default();
    let mut decl = workload_declaration(path.clone());
    decl.tracks = vec!["unknown".into()];
    let mut spec = ReconcileSpec { tokens: vec![decl] };
    assert!(reconcile(&store, &config, &spec).await.is_err());
    assert!(pending_managed_tokens(&store).await.is_empty());

    spec.tokens[0].tracks = vec!["audits".into(), "reviews".into()];
    let id = "0".repeat(32);
    let secret = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([255; 32]);
    let principal = store
        .provision_principal("processor", WORKLOAD_PRINCIPAL_ISSUER, "workload:processor")
        .await
        .unwrap();
    store
        .begin_token_reconciliation()
        .await
        .unwrap()
        .create_managed_token(Token {
            id: id.clone(),
            digest: sha256(secret.as_bytes()),
            principal_id: principal.id,
            scopes: vec![config.auth.upload_scope.clone()],
            track_scope: Some(spec.tokens[0].tracks.clone()),
            subject_allowlist: None,
            expires_at: Some(now() + 12 * 3600),
            revoked_at: None,
            last_used_at: None,
            managed_name: Some("processor".into()),
            managed_output_path: Some(path.to_str().unwrap().into()),
            managed_cleaned_at: None,
            managed_reader_gid: None,
        })
        .await
        .unwrap();
    fs::write(
        &path,
        format!("{}{id}_{secret}\r\n", config.site.token_prefix),
    )
    .unwrap();
    let pass = reconcile(&store, &config, &spec).await.unwrap();
    assert_eq!((pass.minted, pass.revoked), (1, 1));
    assert_eq!(reconcile(&store, &config, &spec).await.unwrap().kept, 1);

    spec.tokens[0].ttl_days = 30;
    assert_eq!(reconcile(&store, &config, &spec).await.unwrap().minted, 1);
    let long_lived = pending_managed_tokens(&store).await.pop().unwrap();
    spec.tokens[0].ttl_days = 1;
    let pass = reconcile(&store, &config, &spec).await.unwrap();
    assert_eq!((pass.minted, pass.revoked), (1, 1));
    assert!(
        store
            .token(&long_lived.id)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn workload_retirement_and_cleanup_continue_after_write_failure() {
    use nexus_server::reconcile::{ReconcileSpec, reconcile};
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };

    // SAFETY: geteuid has no arguments or side effects.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let root = root.path().canonicalize().unwrap();
    let blocked = root.join("blocked");
    fs::create_dir(&blocked).unwrap();
    let retired_path = blocked.join("retired");
    let unsafe_path = root.join("unsafe");
    let genuine_path = root.join("genuine");
    let mut unsafe_decl = workload_declaration(unsafe_path.clone());
    unsafe_decl.name = "unsafe".into();
    let mut genuine_decl = workload_declaration(genuine_path.clone());
    genuine_decl.name = "genuine".into();
    let store = MemoryStore::default();
    let config = workload_config();
    let mut spec = ReconcileSpec {
        tokens: vec![
            workload_declaration(retired_path.clone()),
            unsafe_decl,
            genuine_decl,
        ],
    };
    reconcile(&store, &config, &spec).await.unwrap();
    let rows = pending_managed_tokens(&store).await;
    let retired = rows
        .iter()
        .find(|row| row.managed_name.as_deref() == Some("processor"))
        .unwrap();
    fs::remove_file(&unsafe_path).unwrap();
    symlink(&retired_path, &unsafe_path).unwrap();

    let mut failed_decl = workload_declaration(blocked.join("replacement"));
    failed_decl.name = "write-failure".into();
    let mut working_decl = workload_declaration(root.join("working"));
    working_decl.name = "working".into();
    spec.tokens = vec![failed_decl, working_decl];
    fs::set_permissions(&blocked, fs::Permissions::from_mode(0o500)).unwrap();
    let result = reconcile(&store, &config, &spec).await;
    fs::set_permissions(&blocked, fs::Permissions::from_mode(0o700)).unwrap();
    let error = result.unwrap_err().to_string();
    assert!(
        error.contains("create temporary credential file")
            && error.contains("remove retired workload credential")
    );
    let pending = pending_managed_tokens(&store).await;
    assert_eq!(pending.len(), 4);
    let row = store.token(&retired.id).await.unwrap().unwrap();
    assert!(row.revoked_at.is_some() && row.managed_cleaned_at.is_none());
    assert!(retired_path.exists());
    assert!(root.join("working").exists());
    assert!(fs::symlink_metadata(&unsafe_path).unwrap().is_symlink());
    assert!(!genuine_path.exists());

    spec.tokens.remove(0);
    let error = reconcile(&store, &config, &spec).await.unwrap_err();
    assert!(error.to_string().contains("preserving unsafe retired"));
    assert!(!retired_path.exists());
    assert!(
        store
            .token(&retired.id)
            .await
            .unwrap()
            .unwrap()
            .managed_cleaned_at
            .is_some()
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn workload_prefix_change_and_hardlinked_retirement() {
    use nexus_server::reconcile::{ReconcileSpec, reconcile};
    use std::fs;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let path = root.join("token");
    let alias = root.join("alias");
    let mut config = workload_config();
    let store = MemoryStore::default();
    let mut spec = ReconcileSpec {
        tokens: vec![workload_declaration(path.clone())],
    };
    reconcile(&store, &config, &spec).await.unwrap();
    let original = pending_managed_tokens(&store).await.pop().unwrap();

    config.site.token_prefix = "changed_prefix_".into();
    let pass = reconcile(&store, &config, &spec).await.unwrap();
    assert_eq!((pass.minted, pass.revoked), (1, 1));
    let replacement = fs::read_to_string(&path).unwrap();
    assert!(replacement.starts_with("changed_prefix_"));
    assert!(
        store
            .token(&original.id)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    );
    let active = pending_managed_tokens(&store).await.pop().unwrap();

    config.site.token_prefix = "retirement_".into();
    fs::hard_link(&path, &alias).unwrap();
    spec.tokens.clear();
    let error = reconcile(&store, &config, &spec).await.unwrap_err();
    assert!(error.to_string().contains("preserving unsafe retired"));
    let row = store.token(&active.id).await.unwrap().unwrap();
    assert!(row.revoked_at.is_some() && row.managed_cleaned_at.is_none());
    assert!(fs::read_to_string(&path).unwrap() == replacement);
    assert!(fs::read_to_string(&alias).unwrap() == replacement);

    fs::remove_file(alias).unwrap();
    reconcile(&store, &config, &spec).await.unwrap();
    assert!(!path.exists());
    assert!(
        store
            .token(&active.id)
            .await
            .unwrap()
            .unwrap()
            .managed_cleaned_at
            .is_some()
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn workload_path_handoff_and_swap() {
    use nexus_server::reconcile::{ReconcileSpec, reconcile};
    use std::fs;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let (p0, p1, p2) = (root.join("p0"), root.join("p1"), root.join("p2"));
    let mut alpha = workload_declaration(p1.clone());
    alpha.name = "alpha".into();
    let mut bravo = workload_declaration(p0.clone());
    bravo.name = "bravo".into();
    let config = workload_config();
    let store = MemoryStore::default();
    let mut spec = ReconcileSpec {
        tokens: vec![bravo, alpha],
    };
    reconcile(&store, &config, &spec).await.unwrap();
    let old_alpha = fs::read_to_string(&p1).unwrap();
    spec.tokens[0].output_path = p1.clone();
    spec.tokens[1].output_path = p2.clone();
    fs::create_dir(&p2).unwrap();
    let error = reconcile(&store, &config, &spec).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("reconcile workload token bravo: refusing to overwrite")
    );
    assert!(fs::read_to_string(&p1).unwrap() == old_alpha && p0.is_file());
    fs::remove_dir(&p2).unwrap();

    let pass = reconcile(&store, &config, &spec).await.unwrap();
    assert_eq!((pass.minted, pass.revoked), (2, 2));
    assert!(!p0.exists() && p1.is_file() && p2.is_file());
    let rows = pending_managed_tokens(&store).await;
    assert_eq!(rows.len(), 2);
    let mut outputs = Vec::new();
    for row in rows {
        let path = if row.managed_name.as_deref() == Some("alpha") {
            &p2
        } else {
            &p1
        };
        assert_eq!(row.managed_output_path.as_deref(), path.to_str());
        let raw = fs::read_to_string(path).unwrap();
        assert!(
            raw.strip_prefix(&config.site.token_prefix)
                .unwrap()
                .starts_with(&row.id)
        );
        outputs.push((path, raw, row.principal_id));
    }
    spec.tokens[0].output_path = p2.clone();
    spec.tokens[1].output_path = p1.clone();
    let mut independent = workload_declaration(root.join("independent"));
    independent.name = "independent".into();
    spec.tokens.push(independent);
    let error = reconcile(&store, &config, &spec)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("cyclic workload token output path swap blocks bravo, alpha"));
    assert!(error.contains("staged move via an intermediate output path"));
    assert!(root.join("independent").is_file());
    for (path, raw, principal) in outputs {
        assert!(fs::read_to_string(path).unwrap() == raw);
        let rows = store.tokens(&principal).await.unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(
            rows.iter().filter(|row| row.revoked_at.is_none()).count(),
            1
        );
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn workload_uninstalled_row_does_not_block_path_handoff() {
    use nexus_server::reconcile::{ReconcileSpec, reconcile};

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let (p, q, r) = (root.join("p"), root.join("q"), root.join("r"));
    let mut alpha = workload_declaration(p.clone());
    alpha.name = "alpha".into();
    let mut bravo = workload_declaration(q.clone());
    bravo.name = "bravo".into();
    let config = workload_config();
    let store = MemoryStore::default();
    let mut spec = ReconcileSpec {
        tokens: vec![alpha, bravo],
    };
    reconcile(&store, &config, &spec).await.unwrap();
    let mut uninstalled = pending_managed_tokens(&store)
        .await
        .into_iter()
        .find(|row| row.managed_name.as_deref() == Some("alpha"))
        .unwrap();
    let stale_id = "0".repeat(32);
    uninstalled.id = stale_id.clone();
    uninstalled.digest = sha256(b"uninstalled credential");
    uninstalled.managed_output_path = Some(r.to_str().unwrap().into());
    store
        .begin_token_reconciliation()
        .await
        .unwrap()
        .create_managed_token(uninstalled)
        .await
        .unwrap();
    assert!(!r.exists());

    spec.tokens[0].output_path = q.clone();
    spec.tokens[1].output_path = r.clone();
    let pass = reconcile(&store, &config, &spec).await.unwrap();
    assert_eq!((pass.minted, pass.kept, pass.revoked), (2, 0, 3));
    assert!(!p.exists() && q.is_file() && r.is_file());
    let stale = store.token(&stale_id).await.unwrap().unwrap();
    assert!(stale.revoked_at.is_some() && stale.managed_cleaned_at.is_some());
    assert_eq!(reconcile(&store, &config, &spec).await.unwrap().kept, 2);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn workload_refuses_to_overwrite_unmanaged_file() {
    use nexus_server::reconcile::{ReconcileSpec, WORKLOAD_PRINCIPAL_ISSUER, reconcile};
    use std::{fs, os::unix::fs::PermissionsExt};

    let root = tempfile::tempdir().unwrap();
    let path = root.path().canonicalize().unwrap().join("operator-file");
    let store = MemoryStore::default();
    fs::write(&path, "operator data").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let spec = ReconcileSpec {
        tokens: vec![workload_declaration(path.clone())],
    };
    let error = reconcile(&store, &workload_config(), &spec)
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("refusing to overwrite unmanaged file at workload credential output path")
    );
    assert!(
        store
            .principal_by_subject(WORKLOAD_PRINCIPAL_ISSUER, "workload:processor")
            .await
            .unwrap()
            .is_none()
    );
    assert!(pending_managed_tokens(&store).await.is_empty());
    assert_eq!(fs::read_to_string(&path).unwrap(), "operator data");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn workload_rejects_writable_output_parent_and_ancestor() {
    use nexus_server::reconcile::{ReconcileSpec, WORKLOAD_PRINCIPAL_ISSUER, reconcile};
    use std::{fs, os::unix::fs::PermissionsExt};

    let root = tempfile::tempdir().unwrap();
    let parent = root.path().canonicalize().unwrap().join("untrusted");
    fs::create_dir_all(parent.join("nested")).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o770)).unwrap();
    let store = MemoryStore::default();
    for (path, expected) in [
        (
            parent.join("token"),
            "output directory must be owned by Nexus",
        ),
        (
            parent.join("nested/token"),
            "ancestor directory is writable by untrusted users",
        ),
    ] {
        let spec = ReconcileSpec {
            tokens: vec![workload_declaration(path.clone())],
        };
        let error = reconcile(&store, &workload_config(), &spec)
            .await
            .unwrap_err();
        assert!(error.to_string().contains(expected), "{error:#}");
        assert!(!path.exists());
    }
    assert!(
        store
            .principal_by_subject(WORKLOAD_PRINCIPAL_ISSUER, "workload:processor")
            .await
            .unwrap()
            .is_none()
    );
    assert!(pending_managed_tokens(&store).await.is_empty());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn workload_rejects_reserved_track_before_retiring_or_minting() {
    use nexus_server::reconcile::{ReconcileSpec, reconcile};
    use std::fs;

    let root = tempfile::tempdir().unwrap();
    let root = root.path().canonicalize().unwrap();
    let path = root.join("token");
    let replacement = root.join("replacement");
    let store = MemoryStore::default();
    let mut config = workload_config();
    let spec = ReconcileSpec {
        tokens: vec![workload_declaration(path.clone())],
    };
    reconcile(&store, &config, &spec).await.unwrap();
    let before = fs::read(&path).unwrap();
    let row = pending_managed_tokens(&store).await.pop().unwrap();
    config.tracks[0].id = "admin".into();
    let mut decl = workload_declaration(replacement.clone());
    decl.name = "replacement".into();
    decl.tracks = vec!["admin".into()];
    let error = reconcile(&store, &config, &ReconcileSpec { tokens: vec![decl] })
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("uses a reserved route"),
        "{error:#}"
    );
    let rows = pending_managed_tokens(&store).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, row.id);
    assert!(rows[0].revoked_at.is_none());
    assert!(!replacement.exists());
    assert!(fs::read(&path).unwrap() == before);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn workload_recovery_cleans_matching_staging_but_preserves_unmanaged_file() {
    use nexus_server::reconcile::{ReconcileSpec, reconcile};
    use std::fs;

    let root = tempfile::tempdir().unwrap();
    let root = root.path().canonicalize().unwrap();
    let path = root.join("token");
    let store = MemoryStore::default();
    let config = workload_config();
    let spec = ReconcileSpec {
        tokens: vec![workload_declaration(path.clone())],
    };
    reconcile(&store, &config, &spec).await.unwrap();
    let row = pending_managed_tokens(&store).await.pop().unwrap();
    let staging = root.join(format!(".nexus-token-{}.tmp", row.id));
    fs::rename(&path, &staging).unwrap();
    fs::write(&path, "operator data").unwrap();
    let pass = reconcile(&store, &config, &ReconcileSpec { tokens: vec![] })
        .await
        .unwrap();
    assert_eq!(pass.revoked, 1);
    assert!(!staging.exists());
    assert_eq!(fs::read_to_string(&path).unwrap(), "operator data");
    assert!(
        store
            .token(&row.id)
            .await
            .unwrap()
            .unwrap()
            .managed_cleaned_at
            .is_some()
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn workload_rotates_extended_acl_and_strips_inherited_acl() {
    use nexus_server::reconcile::{ReconcileSpec, reconcile};
    use rustix::{
        fs::{XattrFlags, fgetxattr, fsetxattr},
        io::Errno,
    };
    use std::{
        fs,
        os::unix::fs::{MetadataExt, PermissionsExt},
    };

    let root = tempfile::tempdir().unwrap();
    let root = root.path().canonicalize().unwrap();
    let path = root.join("token");
    let store = MemoryStore::default();
    let config = workload_config();
    let mut decl = workload_declaration(path.clone());
    decl.mode = Some("0440".into());
    let spec = ReconcileSpec { tokens: vec![decl] };
    reconcile(&store, &config, &spec).await.unwrap();
    let old = pending_managed_tokens(&store).await.pop().unwrap();

    let mut acl = 2u32.to_le_bytes().to_vec();
    for (tag, perms, id) in [
        (0x01u16, 7u16, u32::MAX),
        (0x02, 4, 65534),
        (0x04, 4, u32::MAX),
        (0x10, 4, u32::MAX),
        (0x20, 0, u32::MAX),
    ] {
        acl.extend(tag.to_le_bytes());
        acl.extend(perms.to_le_bytes());
        acl.extend(id.to_le_bytes());
    }
    let file = fs::File::open(&path).unwrap();
    let access_acl = "system.posix_acl_access";
    match fsetxattr(&file, access_acl, &acl, XattrFlags::empty()) {
        Ok(()) => {}
        Err(Errno::OPNOTSUPP | Errno::NOSYS) => {
            eprintln!("test filesystem does not support POSIX ACLs");
            return;
        }
        Err(error) => panic!("set access ACL: {error}"),
    }
    file.set_permissions(fs::Permissions::from_mode(0o440))
        .unwrap();
    assert_eq!(file.metadata().unwrap().mode() & 0o777, 0o440);
    fsetxattr(
        fs::File::open(&root).unwrap(),
        "system.posix_acl_default",
        &acl,
        XattrFlags::empty(),
    )
    .unwrap();
    let inherited = root.join("acl-probe");
    fs::write(&inherited, "").unwrap();
    assert!(
        fgetxattr(
            fs::File::open(&inherited).unwrap(),
            access_acl,
            &mut [0; 64]
        )
        .is_ok()
    );

    let pass = reconcile(&store, &config, &spec).await.unwrap();
    assert_eq!((pass.minted, pass.revoked), (1, 1));
    let file = fs::File::open(path).unwrap();
    assert_eq!(
        fgetxattr(&file, access_acl, &mut [0; 64]),
        Err(Errno::NODATA)
    );
    assert_eq!(file.metadata().unwrap().mode() & 0o777, 0o440);
    assert!(
        store
            .token(&old.id)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires strace and a fresh disposable PostgreSQL database in NEXUS_TEST_DATABASE_URL"]
async fn workload_retirement_retries_directory_sync() {
    use nexus_server::reconcile::{ReconcileSpec, reconcile};
    use std::{fs, process::Command};

    let url = std::env::var("NEXUS_TEST_DATABASE_URL").unwrap();
    let store = PgStore::connect(&url).await.unwrap();
    store.migrate().await.unwrap();
    let config = workload_config();
    let root = tempfile::tempdir().unwrap();
    let root = root.path().canonicalize().unwrap();
    let path = root.join("token");
    let mint = ReconcileSpec {
        tokens: vec![workload_declaration(path.clone())],
    };
    reconcile(&store, &config, &mint).await.unwrap();
    let row = pending_managed_tokens(&store).await.pop().unwrap();
    let retire = ReconcileSpec { tokens: vec![] };
    let spec_path = root.join("empty.json");
    fs::write(&spec_path, r#"{"tokens":[]}"#).unwrap();
    for first in [true, false] {
        let output = Command::new("strace")
            .args([
                "-f",
                "-y",
                "-e",
                "trace=unlinkat,fsync",
                "-e",
                "inject=fsync:error=EIO:when=1",
            ])
            .arg(env!("CARGO_BIN_EXE_nexus-server"))
            .args(["tokens", "reconcile", "--spec"])
            .arg(&spec_path)
            .env("NEXUS_DATABASE_URL", &url)
            .env_remove("NEXUS_CONFIG")
            .env_remove("NEXUS_UPLOAD_SCOPE")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        let fd = format!("<{}>)", root.display());
        let injected = stderr.find(&fd).expect("directory fsync");
        assert!(
            !output.status.success()
                && stderr[injected..]
                    .lines()
                    .next()
                    .is_some_and(|line| { line.contains("EIO") && line.contains("INJECTED") }),
            "{stderr}"
        );
        assert_eq!(stderr[..injected].contains("unlinkat("), first, "{stderr}");
        assert!(!path.exists());
        let row = store.token(&row.id).await.unwrap().unwrap();
        assert!(row.revoked_at.is_some() && row.managed_cleaned_at.is_none());
    }
    reconcile(&store, &config, &retire).await.unwrap();
    assert!(
        store
            .token(&row.id)
            .await
            .unwrap()
            .unwrap()
            .managed_cleaned_at
            .is_some()
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires strace and a fresh disposable PostgreSQL database in NEXUS_TEST_DATABASE_URL"]
async fn workload_post_rename_failure() {
    assert_workload_post_rename_failure(true).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires strace and a fresh disposable PostgreSQL database in NEXUS_TEST_DATABASE_URL"]
async fn workload_initial_mint_post_rename_failure() {
    assert_workload_post_rename_failure(false).await;
}

#[cfg(target_os = "linux")]
async fn assert_workload_post_rename_failure(rotation: bool) {
    use nexus_server::reconcile::{ReconcileSpec, reconcile};
    use std::{fs, process::Command};

    let url = std::env::var("NEXUS_TEST_DATABASE_URL").unwrap();
    let store = PgStore::connect(&url).await.unwrap();
    store.migrate().await.unwrap();
    let config = nexus_core::NexusConfig::default();
    let root = tempfile::tempdir().unwrap();
    let path = root.path().canonicalize().unwrap().join("token");
    let mut decl = workload_declaration(path.clone());
    decl.tracks = vec!["audits".into()];
    let mut spec = ReconcileSpec { tokens: vec![decl] };
    let mut old = None;
    if rotation {
        reconcile(&store, &config, &spec).await.unwrap();
        old = Some(pending_managed_tokens(&store).await.pop().unwrap());
    }
    let spec_path = root.path().join("spec.json");
    fs::write(
        &spec_path,
        json!({ "tokens": [{
            "name": "processor", "tracks": ["audits", "reviews"], "ttl_days": 1,
            "mode": "0400", "output_path": path,
        }]})
        .to_string(),
    )
    .unwrap();
    let fail_directory_sync = || {
        Command::new("strace")
            .args([
                "-f",
                "-y",
                "-e",
                "trace=fsync,renameat,renameat2",
                "-e",
                "inject=fsync:error=EIO:when=2",
            ])
            .arg(env!("CARGO_BIN_EXE_nexus-server"))
            .args(["tokens", "reconcile", "--spec"])
            .arg(&spec_path)
            .env("NEXUS_DATABASE_URL", &url)
            .env_remove("NEXUS_CONFIG")
            .env_remove("NEXUS_UPLOAD_SCOPE")
            .output()
            .unwrap()
    };
    let output = fail_directory_sync();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success() && stderr.contains("verify installed workload credential"),
        "{stderr}"
    );
    assert!(
        stderr.contains("EIO") && stderr.contains("INJECTED"),
        "{stderr}"
    );

    let installed = fs::read_to_string(&path).unwrap();
    let id = installed
        .strip_prefix(&config.site.token_prefix)
        .unwrap()
        .split_once('_')
        .unwrap()
        .0;
    let active_count = 1 + usize::from(rotation);
    assert_eq!(pending_managed_tokens(&store).await.len(), active_count);
    if let Some(old) = &old {
        assert_ne!(id, old.id);
    }
    for id in std::iter::once(id).chain(old.iter().map(|row| row.id.as_str())) {
        assert!(store.token(id).await.unwrap().unwrap().revoked_at.is_none());
    }
    let output = fail_directory_sync();
    let stderr = String::from_utf8_lossy(&output.stderr);
    let directory_fd = format!("<{}>)", path.parent().unwrap().display());
    assert!(
        !output.status.success()
            && !stderr.contains("renameat(")
            && !stderr.contains("renameat2(")
            && stderr.lines().any(|line| line.contains("fsync(")
                && line.contains(&directory_fd)
                && line.contains("EIO")
                && line.contains("INJECTED")),
        "{stderr}"
    );
    assert_eq!(pending_managed_tokens(&store).await.len(), active_count);
    for id in std::iter::once(id).chain(old.iter().map(|row| row.id.as_str())) {
        assert!(store.token(id).await.unwrap().unwrap().revoked_at.is_none());
    }
    spec.tokens[0].tracks.push("reviews".into());
    let pass = reconcile(&store, &config, &spec).await.unwrap();
    assert_eq!(
        (pass.minted, pass.kept, pass.revoked),
        (0, 1, usize::from(rotation))
    );
    assert!(fs::read_to_string(&path).unwrap() == installed);
    if let Some(old) = old {
        assert!(
            store
                .token(&old.id)
                .await
                .unwrap()
                .unwrap()
                .revoked_at
                .is_some()
        );
    }
}

async fn postgres_audit(store: &Arc<PgStore>) {
    let (rid, pid) = audit_routes(store.clone()).await;
    for (table, id) in [("reviews", rid), ("audit_bundles", pid)] {
        let canonical: String =
            sqlx::query_scalar(&format!("SELECT document::text FROM {table} WHERE id=$1"))
                .bind(&id)
                .fetch_one(&store.pool)
                .await
                .unwrap();
        assert_eq!(sha256(canonical.as_bytes()), id);
        assert!(canonical.contains("-0.0") && canonical.contains("1e+20"));
    }
    let reason: String = sqlx::query_scalar("SELECT reason FROM review_hold_overrides")
        .fetch_one(&store.pool)
        .await
        .unwrap();
    assert_eq!(reason, "reviewed for release");
    let snapshots: (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE published_at IS NOT NULL),
        count(published_dandiset_snapshot_text) FROM reviews WHERE dandiset_id='000124'",
    )
    .fetch_one(&store.pool)
    .await
    .unwrap();
    assert_eq!(snapshots, (1, 1));
    let asset_rate = "SELECT document->>'analysis_sample_rate_hz' FROM review_assets \
                      WHERE dandiset_id='000123' AND asset_id='asset-one'";
    let rate: String = sqlx::query_scalar(asset_rate)
        .fetch_one(&store.pool)
        .await
        .unwrap();
    assert_eq!(rate, "1e-05");
    let mut conn = store.pool.acquire().await.unwrap();
    let columns = nexus_server::db::RESULT_COLUMNS.join(",");
    let mut copy = conn
        .copy_out_raw(&format!(
            r#"COPY (
        SELECT {columns} FROM v_result_table WHERE track_id='reviews'
        ORDER BY dandiset_id COLLATE "C", review_id COLLATE "C", asset_id COLLATE "C"
    ) TO STDOUT WITH (FORMAT csv, DELIMITER E'\t', HEADER true)"#
        ))
        .await
        .unwrap();
    let mut sql_tsv = Vec::new();
    while let Some(chunk) = std::future::poll_fn(|cx| copy.as_mut().poll_next(cx)).await {
        sql_tsv.extend_from_slice(&chunk.unwrap());
    }
    drop(copy);
    drop(conn);
    let (oidc, provider) = mock_oidc().await;
    let nexus = app(store.clone(), &oidc, false).await;
    let public = text(get(&nexus, "/reviews/data/results.tsv", None).await).await;
    assert_eq!(public.as_bytes(), sql_tsv);
    assert!(public.contains("\t1e-05\t"));
    let memory = Arc::new(MemoryStore::default());
    store_roundtrip(memory.clone()).await;
    audit_routes(memory.clone()).await;
    assert_eq!(
        store.public_impact(&REVIEWS).await.unwrap(),
        memory.public_impact(&REVIEWS).await.unwrap()
    );
    let memory_nexus = app(memory, &oidc, false).await;
    assert_eq!(
        public,
        text(get(&memory_nexus, "/reviews/data/results.tsv", None).await).await
    );
    assert!(public.contains("\tn_findings\tn_verified_findings\n"));
    provider.abort();

    stale_credentials(store.as_ref()).await;
    let principal = store
        .provision_principal("locked-test", "test:issuer", "locked-test")
        .await
        .unwrap();
    let principal_id = principal.id.as_str();
    let actor = Credential::principal(principal_id);
    let original = store
        .metadata(&REVIEWS, "000123", false)
        .await
        .unwrap()
        .unwrap();
    let mut locked = store.pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM dandisets WHERE id='000123' FOR UPDATE")
        .execute(&mut *locked)
        .await
        .unwrap();
    let expiry = now() + 1;
    let expiring = store.put_metadata(
        Credential {
            token_expires_at: Some(expiry),
            ..actor
        },
        &REVIEWS,
        DandisetMetadata::validate("000123", metadata(json!({"expiring_write":true}))).unwrap(),
    );
    tokio::pin!(expiring);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(100), &mut expiring)
            .await
            .is_err()
    );
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    assert!(now() > expiry);
    locked.commit().await.unwrap();
    assert!(matches!(expiring.await, Err(StoreError::Unauthorized)));
    assert_eq!(
        store
            .metadata(&REVIEWS, "000123", false)
            .await
            .unwrap()
            .unwrap(),
        original
    );

    store
        .create_token(actor, credential_cases("locked-token", principal_id, None))
        .await
        .unwrap();
    let audit_id = id(&audit_fixture().doc);
    for (token_id, lock_offboarding) in [
        (
            Some("locked-token"),
            "UPDATE api_tokens SET revoked_at=1 WHERE id='locked-token'",
        ),
        (
            None,
            "UPDATE principals SET disabled_at=1 WHERE id='locked-test'",
        ),
    ] {
        let mut offboarding = store.pool.begin().await.unwrap();
        sqlx::query(lock_offboarding)
            .execute(&mut *offboarding)
            .await
            .unwrap();
        let mut doc = metadata(json!({}));
        doc["dandiset_id"] = json!("000321");
        let write = store.put_metadata(
            Credential { token_id, ..actor },
            &REVIEWS,
            DandisetMetadata::validate("000321", doc).unwrap(),
        );
        tokio::pin!(write);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), &mut write)
                .await
                .is_err()
        );
        let moderate = store.moderate(
            actor,
            &AUDITS,
            &audit_id,
            Action::Unpublish,
            now(),
            PublicationApproval::default(),
        );
        if token_id.is_none() {
            let session_id = sha256(b"concurrent-offboarding-session");
            let create_session = store.create_session(
                nexus_server::db::Session {
                    id: session_id.clone(),
                    principal_id: principal_id.to_owned(),
                    csrf: "test".into(),
                    reviewer: true,
                    pilot: false,
                    phemus_user: false,
                    verified_email: None,
                    expires_at: now() + 60,
                },
                now(),
            );
            tokio::pin!(create_session);
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(100), &mut create_session)
                    .await
                    .is_err()
            );
            tokio::pin!(moderate);
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(100), &mut moderate)
                    .await
                    .is_err()
            );
            offboarding.commit().await.unwrap();
            assert!(matches!(moderate.await, Err(StoreError::Unauthorized)));
            assert!(matches!(
                create_session.await,
                Err(StoreError::Unauthorized)
            ));
            assert!(store.session(&session_id).await.unwrap().is_none());
        } else {
            offboarding.commit().await.unwrap();
        }
        assert!(matches!(write.await, Err(StoreError::Unauthorized)));
        assert!(
            store
                .metadata(&REVIEWS, "000321", false)
                .await
                .unwrap()
                .is_none()
        );
    }
}
