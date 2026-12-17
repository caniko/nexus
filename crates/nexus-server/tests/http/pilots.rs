use super::*;
use nexus_core::{NexusConfig, TrackKind};
use nexus_server::{
    db::{PilotDeliverableInput, PilotMatchKind, PilotWorkspaceInput},
    web::RateLimit,
};

fn beloda_phemus_config() -> NexusConfig {
    let mut config = NexusConfig::default();
    config.site.title = "Beloda Nexus".into();
    config.site.org_name = "Beloda".into();
    config.site.org_url = Some("https://beloda.co".into());
    config.site.public_origin = "https://nexus.beloda.co".into();
    config.tracks = vec![track("phemus", TrackKind::Audit, false)];
    config
}

async fn login_with_claims(
    nexus: &Router,
    oidc: &Mock,
    login_path: &str,
    claims: Option<CustomBrowserClaims>,
) -> (String, String) {
    *oidc.custom_browser.lock().unwrap() = claims;
    let start = get(nexus, login_path, None).await;
    assert_eq!(start.status(), StatusCode::SEE_OTHER);
    let authorize = url::Url::parse(start.headers()[header::LOCATION].to_str().unwrap()).unwrap();
    let params: std::collections::HashMap<_, _> = authorize.query_pairs().into_owned().collect();
    let scopes: Vec<String> = params["scope"]
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    assert!(scopes.iter().any(|s| s == "openid"));
    assert_eq!(params["code_challenge_method"], "S256");
    *oidc.requested_scopes.lock().unwrap() = scopes;
    *oidc.nonce.lock().unwrap() = Some((params["nonce"].clone(), params["code_challenge"].clone()));
    let binding = start.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let callback_path = format!(
        "/auth/callback?code=mock-web-code&state={}",
        params["state"]
    );
    let finished = get(nexus, &callback_path, Some(&binding)).await;
    assert_eq!(finished.status(), StatusCode::SEE_OTHER);
    let location = finished.headers()[header::LOCATION]
        .to_str()
        .unwrap()
        .to_owned();
    let session_cookie = finished.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    *oidc.custom_browser.lock().unwrap() = None;
    (session_cookie, location)
}

async fn logout_cookie(nexus: &Router, cookie: &str) {
    let page = get(nexus, "/auth/logout", Some(cookie)).await;
    assert_eq!(page.status(), StatusCode::OK);
    let html = text(page).await;
    let csrf = hidden(&html, "name=\"csrf\" value=\"", '"');
    let out = form(nexus, "/auth/logout", cookie, &[("csrf", &csrf)]).await;
    assert_eq!(out.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn pilot_entitlement_isolation_post_login_and_logout() {
    let store = Arc::new(MemoryStore::default());
    let (oidc, provider) = mock_oidc().await;
    let nexus = app_with(
        store.clone(),
        &oidc,
        false,
        beloda_phemus_config(),
        RateLimit::default(),
    )
    .await;

    // 1. Public /phemus ledger remains accessible anonymously; private pilot routes fail closed.
    let public_phemus = get(&nexus, "/phemus", None).await;
    assert_eq!(public_phemus.status(), StatusCode::OK);

    for (path, expected_next) in [
        (
            "/pilots/workspace",
            "/auth/login?next=%2Fpilots%2Fworkspace",
        ),
        ("/phemus/pilot", "/auth/login?next=%2Fphemus%2Fpilot"),
        (
            "/pilots/workspace/acme-bio",
            "/auth/login?next=%2Fpilots%2Fworkspace%2Facme-bio",
        ),
        (
            "/pilots/workspace/acme-bio/deliverables/w8-report",
            "/auth/login?next=%2Fpilots%2Fworkspace%2Facme-bio%2Fdeliverables%2Fw8-report",
        ),
        ("/admin/pilots", "/auth/login?next=%2Fadmin%2Fpilots"),
    ] {
        let resp = get(&nexus, path, None).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER, "path={path}");
        assert_eq!(
            resp.headers()[header::LOCATION],
            expected_next,
            "path={path}"
        );
    }

    for api_path in [
        "/api/v1/pilots/workspaces",
        "/api/v1/pilots/workspaces/acme-bio",
        "/api/v1/pilots/workspaces/acme-bio/deliverables/w8-report",
    ] {
        let resp = get(&nexus, api_path, None).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "api={api_path}");
    }
    let unauth_post = send(
        &nexus,
        request(Method::POST, "/admin/pilots/workspaces")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded"),
        "slug=acme-bio",
    )
    .await;
    assert_eq!(unauth_post.status(), StatusCode::UNAUTHORIZED);

    // Seed two isolated pilot workspaces via the store (Pilot A = acme-bio, Pilot B = beta-labs).
    let pilots = store.pilots().unwrap();
    pilots
        .upsert_workspace(
            None,
            PilotWorkspaceInput {
                slug: "acme-bio".into(),
                title: "Acme Bio W8 Pilot".into(),
                organization: "Acme Bio".into(),
                status: "active".into(),
                onboarding_summary: "Initial cohort audit scope for Acme Bio.".into(),
                scope_notes: "Tracks: private benchmark run A\nContact: pilot-a@acme.example"
                    .into(),
            },
            now(),
        )
        .await
        .unwrap();
    pilots
        .upsert_workspace(
            None,
            PilotWorkspaceInput {
                slug: "beta-labs".into(),
                title: "Beta Labs Confidential Pilot".into(),
                organization: "Beta Labs".into(),
                status: "delivering".into(),
                onboarding_summary: "Confidential Beta Labs benchmark verification.".into(),
                scope_notes: "SECRET_BETA_SCOPE_TOKEN".into(),
            },
            now(),
        )
        .await
        .unwrap();
    pilots
        .bind_member(
            None,
            "acme-bio",
            PilotMatchKind::Subject,
            "pilot-alpha-sub",
            "pilot",
            now(),
        )
        .await
        .unwrap();
    pilots
        .bind_member(
            None,
            "beta-labs",
            PilotMatchKind::Subject,
            "pilot-beta-sub",
            "pilot",
            now(),
        )
        .await
        .unwrap();
    // Even if a non-pilot user's subject is bound in DB, lacking phemus-pilot MUST still 403!
    pilots
        .bind_member(
            None,
            "acme-bio",
            PilotMatchKind::Subject,
            "phemus-user-only-sub",
            "pilot",
            now(),
        )
        .await
        .unwrap();
    pilots
        .put_deliverable(
            None,
            PilotDeliverableInput {
                workspace_slug: "beta-labs".into(),
                id: "beta-secret".into(),
                title: "Beta Confidential Report".into(),
                summary: "Restricted to Beta Labs".into(),
                filename: "beta-report.md".into(),
                content_type: "text/markdown".into(),
                data: b"# Beta Confidential\nTOP_SECRET_BETA_PAYLOAD\n".to_vec(),
            },
            now(),
        )
        .await
        .unwrap();

    // 2. Authenticated user with NO groups receives 403 on pilot & admin routes, 200 on /auth/sessions.
    let (ordinary_cookie, ordinary_landing) = login_with_claims(
        &nexus,
        &oidc,
        "/auth/login",
        Some(CustomBrowserClaims {
            sub: "ordinary-sub".into(),
            groups: vec![],
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(ordinary_landing, "/");
    assert_eq!(
        get(&nexus, "/auth/sessions", Some(&ordinary_cookie))
            .await
            .status(),
        StatusCode::OK
    );
    for forbidden_path in [
        "/pilots/workspace",
        "/phemus/pilot",
        "/pilots/workspace/acme-bio",
        "/api/v1/pilots/workspaces",
        "/api/v1/pilots/workspaces/acme-bio",
        "/admin",
        "/admin/pilots",
    ] {
        let resp = get(&nexus, forbidden_path, Some(&ordinary_cookie)).await;
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "ordinary user on {forbidden_path}"
        );
    }

    // 3. Authenticated user with ONLY phemus-users (no phemus-pilot) receives 403 even if bound.
    let (phemus_only_cookie, phemus_only_landing) = login_with_claims(
        &nexus,
        &oidc,
        "/auth/login",
        Some(CustomBrowserClaims {
            sub: "phemus-user-only-sub".into(),
            groups: vec!["phemus-users".into()],
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(phemus_only_landing, "/");
    for forbidden_path in [
        "/pilots/workspace",
        "/phemus/pilot",
        "/pilots/workspace/acme-bio",
        "/api/v1/pilots/workspaces",
        "/api/v1/pilots/workspaces/acme-bio",
        "/admin",
        "/admin/pilots",
    ] {
        let resp = get(&nexus, forbidden_path, Some(&phemus_only_cookie)).await;
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "phemus-users-only on {forbidden_path}"
        );
    }

    // 4. Non-admin reviewer can access /admin but gets 403 on private pilot workspaces and /admin/pilots.
    let (reviewer_cookie, reviewer_landing) = login_with_claims(
        &nexus,
        &oidc,
        "/auth/login",
        Some(CustomBrowserClaims {
            sub: "reviewer-only-sub".into(),
            groups: vec!["nexus-reviewers".into()],
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(reviewer_landing, "/");
    assert_eq!(
        get(&nexus, "/admin", Some(&reviewer_cookie)).await.status(),
        StatusCode::OK
    );
    for forbidden_path in [
        "/pilots/workspace",
        "/phemus/pilot",
        "/api/v1/pilots/workspaces",
        "/admin/pilots",
    ] {
        assert_eq!(
            get(&nexus, forbidden_path, Some(&reviewer_cookie))
                .await
                .status(),
            StatusCode::FORBIDDEN,
            "non-admin reviewer on {forbidden_path}"
        );
    }

    // 5. External phemus-pilot user (Pilot A) with NO deliverables yet:
    //    - bare /auth/login redirects straight to /pilots/workspace
    //    - sees own workspace + trustworthy "Workspace provisioned — awaiting first delivery artifact" state
    //    - gets 403 on reviewer/admin routes
    //    - gets 404 (fail-closed) on Pilot B's workspace & deliverables and never sees Pilot B metadata!
    let (pilot_a_cookie, pilot_a_landing) = login_with_claims(
        &nexus,
        &oidc,
        "/auth/login",
        Some(CustomBrowserClaims {
            sub: "pilot-alpha-sub".into(),
            groups: vec!["phemus-users".into(), "phemus-pilot".into()],
            roles: vec!["phemus-pilot".into()],
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(pilot_a_landing, "/pilots/workspace");

    // Already signed-in pilot hitting bare /auth/login routes to /pilots/workspace too.
    let relogin = get(&nexus, "/auth/login", Some(&pilot_a_cookie)).await;
    assert_eq!(relogin.status(), StatusCode::SEE_OTHER);
    assert_eq!(relogin.headers()[header::LOCATION], "/pilots/workspace");

    // Unsafe external ?next falls back to /pilots/workspace for pilot users.
    let (_, unsafe_fallback) = login_with_claims(
        &nexus,
        &oidc,
        "/auth/login?next=https://evil.example/phish",
        Some(CustomBrowserClaims {
            sub: "pilot-alpha-sub".into(),
            groups: vec!["phemus-users".into(), "phemus-pilot".into()],
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(unsafe_fallback, "/pilots/workspace");

    // Explicit safe ?next=/phemus/pilot is honored.
    let (pilot_a_cookie, explicit_landing) = login_with_claims(
        &nexus,
        &oidc,
        "/auth/login?next=%2Fphemus%2Fpilot",
        Some(CustomBrowserClaims {
            sub: "pilot-alpha-sub".into(),
            groups: vec!["phemus-users".into(), "phemus-pilot".into()],
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(explicit_landing, "/phemus/pilot");

    assert_eq!(
        get(&nexus, "/auth/sessions", Some(&pilot_a_cookie))
            .await
            .status(),
        StatusCode::OK
    );

    // Pilot A sees own workspace + awaiting-first-delivery state, zero Pilot B leakage.
    for own_path in [
        "/pilots/workspace",
        "/phemus/pilot",
        "/pilots/workspace/acme-bio",
    ] {
        let resp = get(&nexus, own_path, Some(&pilot_a_cookie)).await;
        assert_eq!(resp.status(), StatusCode::OK, "own_path={own_path}");
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
        let html = text(resp).await;
        assert!(html.contains("Acme Bio W8 Pilot"));
        assert!(html.contains("Workspace provisioned — awaiting first delivery artifact"));
        assert!(!html.contains("Beta Labs"));
        assert!(!html.contains("SECRET_BETA_SCOPE_TOKEN"));
    }

    // Pilot A API list returns ONLY acme-bio.
    let api_list = get(&nexus, "/api/v1/pilots/workspaces", Some(&pilot_a_cookie)).await;
    assert_eq!(api_list.status(), StatusCode::OK);
    let list_json: Value = serde_json::from_str(&text(api_list).await).unwrap();
    assert_eq!(list_json["entitled"], json!(true));
    assert_eq!(list_json["provisioned"], json!(true));
    let workspaces = list_json["workspaces"].as_array().unwrap();
    assert_eq!(workspaces.len(), 1);
    assert_eq!(workspaces[0]["slug"], json!("acme-bio"));

    // Pilot A MUST NEVER access or infer Pilot B's workspace or deliverables.
    for cross_tenant_path in [
        "/pilots/workspace/beta-labs",
        "/pilots/workspace/beta-labs/deliverables/beta-secret",
        "/pilots/workspace/acme-bio/deliverables/beta-secret",
        "/pilots/workspace/nonexistent-tenant",
        "/api/v1/pilots/workspaces/beta-labs",
        "/api/v1/pilots/workspaces/beta-labs/deliverables/beta-secret",
        "/api/v1/pilots/workspaces/acme-bio/deliverables/beta-secret",
        "/api/v1/pilots/workspaces/nonexistent-tenant",
    ] {
        let resp = get(&nexus, cross_tenant_path, Some(&pilot_a_cookie)).await;
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "cross-tenant path={cross_tenant_path}"
        );
        let body = text(resp).await;
        assert!(!body.contains("Beta Labs"));
        assert!(!body.contains("TOP_SECRET_BETA_PAYLOAD"));
    }

    // Pilot A MUST continue to receive 403 on all reviewer/admin routes.
    for reviewer_path in ["/admin", "/admin/phemus", "/admin/tokens", "/admin/pilots"] {
        assert_eq!(
            get(&nexus, reviewer_path, Some(&pilot_a_cookie))
                .await
                .status(),
            StatusCode::FORBIDDEN,
            "pilot on reviewer route {reviewer_path}"
        );
    }

    // 6. Attach a deliverable to Pilot A via admin console (/admin/pilots) with CSRF check.
    let (admin_cookie, _) = login_with_claims(&nexus, &oidc, "/auth/login", None).await;
    let admin_pilots = get(&nexus, "/admin/pilots", Some(&admin_cookie)).await;
    assert_eq!(admin_pilots.status(), StatusCode::OK);
    let admin_csrf = hidden(&text(admin_pilots).await, "name=\"csrf\" value=\"", '"');

    // Missing CSRF fails closed with 403.
    let bad_csrf = form(
        &nexus,
        "/admin/pilots/workspaces/acme-bio/deliverables",
        &admin_cookie,
        &[
            ("csrf", "wrong-csrf"),
            ("id", "w8-summary"),
            ("title", "W8 Audit Summary"),
            ("filename", "w8-summary.md"),
            ("content", "# Acme W8\n"),
        ],
    )
    .await;
    assert_eq!(bad_csrf.status(), StatusCode::FORBIDDEN);

    // Valid admin CSRF attaches deliverable.
    let attach = form(
        &nexus,
        "/admin/pilots/workspaces/acme-bio/deliverables",
        &admin_cookie,
        &[
            ("csrf", &admin_csrf),
            ("id", "w8-summary"),
            ("title", "W8 Audit Summary"),
            ("summary", "Cleared pilot report for Acme Bio"),
            ("filename", "w8-summary.md"),
            ("content_type", "text/markdown"),
            ("encoding", "utf8"),
            ("content", "# Acme Bio W8 Deliverable\nmetric=0.98\n"),
        ],
    )
    .await;
    assert_eq!(attach.status(), StatusCode::SEE_OTHER);

    // Pilot A now sees and downloads their deliverable with strict sandbox headers.
    let detail_api = get(
        &nexus,
        "/api/v1/pilots/workspaces/acme-bio",
        Some(&pilot_a_cookie),
    )
    .await;
    assert_eq!(detail_api.status(), StatusCode::OK);
    let detail_json: Value = serde_json::from_str(&text(detail_api).await).unwrap();
    assert_eq!(detail_json["deliverables"].as_array().unwrap().len(), 1);
    assert_eq!(detail_json["deliverables"][0]["id"], json!("w8-summary"));

    for dl_path in [
        "/pilots/workspace/acme-bio/deliverables/w8-summary",
        "/api/v1/pilots/workspaces/acme-bio/deliverables/w8-summary",
    ] {
        let dl = get(&nexus, dl_path, Some(&pilot_a_cookie)).await;
        assert_eq!(dl.status(), StatusCode::OK, "dl_path={dl_path}");
        assert_eq!(
            dl.headers()[header::CONTENT_TYPE],
            "text/markdown; charset=utf-8"
        );
        assert_eq!(
            dl.headers()[header::CONTENT_DISPOSITION],
            "attachment; filename=\"w8-summary.md\""
        );
        assert_eq!(
            dl.headers()[header::CONTENT_SECURITY_POLICY],
            "sandbox; default-src 'none'"
        );
        assert_eq!(dl.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(text(dl).await, "# Acme Bio W8 Deliverable\nmetric=0.98\n");
    }

    // 7. Unbound phemus-pilot user (role-only claim) still gets 200 provisioned-awaiting state,
    //    NOT a 404 or access to Acme/Beta workspaces.
    let (unbound_cookie, unbound_landing) = login_with_claims(
        &nexus,
        &oidc,
        "/auth/login",
        Some(CustomBrowserClaims {
            sub: "new-prospect-sub".into(),
            groups: vec!["phemus-users".into()],
            roles: vec!["phemus-pilot".into()],
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(unbound_landing, "/pilots/workspace");
    let unbound_page = get(&nexus, "/pilots/workspace", Some(&unbound_cookie)).await;
    assert_eq!(unbound_page.status(), StatusCode::OK);
    let unbound_html = text(unbound_page).await;
    assert!(unbound_html.contains("Workspace provisioned — awaiting first delivery artifact"));
    assert!(!unbound_html.contains("Acme Bio"));
    assert!(!unbound_html.contains("Beta Labs"));

    let unbound_api = get(&nexus, "/api/v1/pilots/workspaces", Some(&unbound_cookie)).await;
    assert_eq!(unbound_api.status(), StatusCode::OK);
    let unbound_json: Value = serde_json::from_str(&text(unbound_api).await).unwrap();
    assert_eq!(unbound_json["entitled"], json!(true));
    assert_eq!(unbound_json["provisioned"], json!(false));
    assert_eq!(unbound_json["workspaces"], json!([]));

    // 8. Logout invalidates Pilot A's session everywhere, while public /phemus stays 200.
    logout_cookie(&nexus, &pilot_a_cookie).await;
    assert_eq!(
        get(&nexus, "/auth/sessions", Some(&pilot_a_cookie))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        get(&nexus, "/api/v1/pilots/workspaces", Some(&pilot_a_cookie))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let after_logout_ws = get(&nexus, "/pilots/workspace", Some(&pilot_a_cookie)).await;
    assert_eq!(after_logout_ws.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        after_logout_ws.headers()[header::LOCATION],
        "/auth/login?next=%2Fpilots%2Fworkspace"
    );
    assert_eq!(get(&nexus, "/phemus", None).await.status(), StatusCode::OK);

    provider.abort();
}

#[tokio::test]
async fn pilot_email_binding_requires_email_scope_and_verified_email_claim() {
    let store = Arc::new(MemoryStore::default());
    let (oidc, provider) = mock_oidc().await;

    let pilots = store.pilots().unwrap();
    pilots
        .upsert_workspace(
            None,
            PilotWorkspaceInput {
                slug: "gamma-org".into(),
                title: "Gamma Org Pilot".into(),
                organization: "Gamma Org".into(),
                status: "provisioned".into(),
                onboarding_summary: "Email-bound pilot workspace".into(),
                scope_notes: "".into(),
            },
            now(),
        )
        .await
        .unwrap();
    pilots
        .bind_member(
            None,
            "gamma-org",
            PilotMatchKind::Email,
            "lead@gamma.example",
            "pilot",
            now(),
        )
        .await
        .unwrap();

    // With default web_scopes ("openid groups"), the provider withholds email claims so
    // email-only bindings fail closed until web_scopes includes "email".
    let default_nexus = app_with(
        store.clone(),
        &oidc,
        false,
        beloda_phemus_config(),
        RateLimit::default(),
    )
    .await;
    let (no_email_scope_cookie, _) = login_with_claims(
        &default_nexus,
        &oidc,
        "/auth/login",
        Some(CustomBrowserClaims {
            sub: "gamma-no-scope-sub".into(),
            groups: vec!["phemus-users".into(), "phemus-pilot".into()],
            email: Some("Lead@Gamma.EXAMPLE".into()),
            email_verified: Some(true),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(
        get(
            &default_nexus,
            "/api/v1/pilots/workspaces/gamma-org",
            Some(&no_email_scope_cookie)
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );

    // Enabling "email" in auth.web_scopes causes Nexus to request the email scope on login.
    let mut email_config = beloda_phemus_config();
    email_config.auth.web_scopes = "openid groups email".into();
    let nexus = app_with(
        store.clone(),
        &oidc,
        false,
        email_config,
        RateLimit::default(),
    )
    .await;

    // Unverified email claim MUST STILL fail closed even when email scope is requested!
    let (unverified_cookie, _) = login_with_claims(
        &nexus,
        &oidc,
        "/auth/login",
        Some(CustomBrowserClaims {
            sub: "spoof-sub".into(),
            groups: vec!["phemus-users".into(), "phemus-pilot".into()],
            email: Some("lead@gamma.example".into()),
            email_verified: Some(false),
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(
        get(
            &nexus,
            "/api/v1/pilots/workspaces/gamma-org",
            Some(&unverified_cookie)
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );

    // Verified email claim (case-insensitive) grants access to gamma-org when email scope is requested.
    let (verified_cookie, _) = login_with_claims(
        &nexus,
        &oidc,
        "/auth/login",
        Some(CustomBrowserClaims {
            sub: "gamma-real-sub".into(),
            groups: vec!["phemus-users".into(), "phemus-pilot".into()],
            email: Some("Lead@Gamma.EXAMPLE".into()),
            email_verified: Some(true),
            ..Default::default()
        }),
    )
    .await;
    let resp = get(
        &nexus,
        "/api/v1/pilots/workspaces/gamma-org",
        Some(&verified_cookie),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let doc: Value = serde_json::from_str(&text(resp).await).unwrap();
    assert_eq!(doc["workspace"]["slug"], json!("gamma-org"));

    provider.abort();
}

#[tokio::test]
async fn admin_base64_deliverable_handles_worst_case_url_encoding_and_enforces_decoded_limit() {
    let store = Arc::new(MemoryStore::default());
    let (oidc, provider) = mock_oidc().await;
    let nexus = app_with(
        store.clone(),
        &oidc,
        false,
        beloda_phemus_config(),
        RateLimit::default(),
    )
    .await;

    let (admin_cookie, _) = login_with_claims(&nexus, &oidc, "/auth/login", None).await;
    let csrf = hidden(
        &text(get(&nexus, "/admin/pilots", Some(&admin_cookie)).await).await,
        "name=\"csrf\" value=\"",
        '"',
    );
    assert_eq!(
        form(
            &nexus,
            "/admin/pilots/workspaces",
            &admin_cookie,
            &[
                ("csrf", &csrf),
                ("slug", "binary-pilot"),
                ("title", "Binary Pilot"),
                ("organization", "Binary Org"),
                ("status", "delivering"),
            ],
        )
        .await
        .status(),
        StatusCode::SEE_OTHER
    );

    // 12 MiB of 0xff bytes base64-encodes to 16 MiB of '/' characters, which expands to ~48 MiB
    // under application/x-www-form-urlencoded (%2F). Must succeed under the form wire limit.
    let payload = vec![0xffu8; 12 * 1024 * 1024];
    let encoded = STANDARD.encode(&payload);
    let attach = form(
        &nexus,
        "/admin/pilots/workspaces/binary-pilot/deliverables",
        &admin_cookie,
        &[
            ("csrf", &csrf),
            ("id", "dense-bin"),
            ("title", "Dense Binary Artifact"),
            ("filename", "dense.bin"),
            ("content_type", "application/octet-stream"),
            ("encoding", "base64"),
            ("content", &encoded),
        ],
    )
    .await;
    assert_eq!(attach.status(), StatusCode::SEE_OTHER);

    let stored = store
        .pilots()
        .unwrap()
        .deliverable("binary-pilot", "dense-bin")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.meta.size_bytes, payload.len() as i64);
    assert_eq!(stored.data, payload);

    // 16 MiB + 1 byte of 0x00 bytes base64-encodes to ~21.3 MiB of 'A' (fits inside the form wire
    // limit) and MUST still be rejected by the 16 MiB decoded size check with 413 Payload Too Large.
    let oversized = vec![0x00u8; nexus_server::db::pilots::MAX_PILOT_DELIVERABLE_BYTES + 1];
    let oversized_encoded = STANDARD.encode(&oversized);
    let too_large = form(
        &nexus,
        "/admin/pilots/workspaces/binary-pilot/deliverables",
        &admin_cookie,
        &[
            ("csrf", &csrf),
            ("id", "oversized-bin"),
            ("title", "Oversized Artifact"),
            ("filename", "oversized.bin"),
            ("content_type", "application/octet-stream"),
            ("encoding", "base64"),
            ("content", &oversized_encoded),
        ],
    )
    .await;
    assert_eq!(too_large.status(), StatusCode::PAYLOAD_TOO_LARGE);

    provider.abort();
}

#[tokio::test]
async fn admin_pilot_provisioning_lifecycle_and_disabled_principal_revocation() {
    let store = Arc::new(MemoryStore::default());
    let (oidc, provider) = mock_oidc().await;
    let nexus = app_with(
        store.clone(),
        &oidc,
        false,
        beloda_phemus_config(),
        RateLimit::default(),
    )
    .await;

    // Admin creates a workspace, binds a subject, and attaches a base64 deliverable via web forms.
    let (admin_cookie, _) = login_with_claims(&nexus, &oidc, "/auth/login", None).await;
    let admin_html = text(get(&nexus, "/admin/pilots", Some(&admin_cookie)).await).await;
    let csrf = hidden(&admin_html, "name=\"csrf\" value=\"", '"');

    assert_eq!(
        form(
            &nexus,
            "/admin/pilots/workspaces",
            &admin_cookie,
            &[
                ("csrf", &csrf),
                ("slug", "delta-bio"),
                ("title", "Delta Bio Pilot"),
                ("organization", "Delta Bio"),
                ("status", "delivering"),
                ("onboarding_summary", "Private pilot cohort for Delta Bio."),
                ("scope_notes", "Target: benchmark bundle v2"),
            ],
        )
        .await
        .status(),
        StatusCode::SEE_OTHER
    );

    assert_eq!(
        form(
            &nexus,
            "/admin/pilots/workspaces/delta-bio/members",
            &admin_cookie,
            &[
                ("csrf", &csrf),
                ("match_kind", "subject"),
                ("match_value", "delta-pilot-sub"),
                ("role_label", "pilot"),
            ],
        )
        .await
        .status(),
        StatusCode::SEE_OTHER
    );

    let payload = b"metric,delta\nscore,0.97\n";
    let encoded = STANDARD.encode(payload);
    assert_eq!(
        form(
            &nexus,
            "/admin/pilots/workspaces/delta-bio/deliverables",
            &admin_cookie,
            &[
                ("csrf", &csrf),
                ("id", "metrics-v2"),
                ("title", "Delta Metrics CSV"),
                ("filename", "delta-metrics.csv"),
                ("content_type", "text/csv"),
                ("encoding", "base64"),
                ("content", &encoded),
            ],
        )
        .await
        .status(),
        StatusCode::SEE_OTHER
    );

    // Pilot user signs in and downloads the deliverable.
    let (pilot_cookie, landing) = login_with_claims(
        &nexus,
        &oidc,
        "/auth/login",
        Some(CustomBrowserClaims {
            sub: "delta-pilot-sub".into(),
            groups: vec!["phemus-users".into(), "phemus-pilot".into()],
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(landing, "/pilots/workspace");
    let dl = get(
        &nexus,
        "/api/v1/pilots/workspaces/delta-bio/deliverables/metrics-v2",
        Some(&pilot_cookie),
    )
    .await;
    assert_eq!(dl.status(), StatusCode::OK);
    assert_eq!(
        dl.headers()[header::CONTENT_TYPE],
        "text/csv; charset=utf-8"
    );
    assert_eq!(
        to_bytes(dl.into_body(), 1024).await.unwrap().as_ref(),
        payload
    );

    // Authorization header mixed with session cookie MUST fail closed (403).
    let mixed = send(
        &nexus,
        request(Method::GET, "/api/v1/pilots/workspaces")
            .header(header::COOKIE, &pilot_cookie)
            .header(header::AUTHORIZATION, "Bearer invalid"),
        Body::empty(),
    )
    .await;
    assert_eq!(mixed.status(), StatusCode::FORBIDDEN);

    // Admin deletes deliverable -> 404 for pilot.
    assert_eq!(
        form(
            &nexus,
            "/admin/pilots/workspaces/delta-bio/deliverables/metrics-v2/delete",
            &admin_cookie,
            &[("csrf", &csrf)],
        )
        .await
        .status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        get(
            &nexus,
            "/api/v1/pilots/workspaces/delta-bio/deliverables/metrics-v2",
            Some(&pilot_cookie),
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );

    // Admin unbinds pilot -> workspace immediately becomes 404.
    assert_eq!(
        form(
            &nexus,
            "/admin/pilots/workspaces/delta-bio/members/remove",
            &admin_cookie,
            &[
                ("csrf", &csrf),
                ("match_kind", "subject"),
                ("match_value", "delta-pilot-sub"),
            ],
        )
        .await
        .status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        get(
            &nexus,
            "/api/v1/pilots/workspaces/delta-bio",
            Some(&pilot_cookie)
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );

    // Disabling the pilot's principal immediately revokes their session (401 on API).
    let principal = store
        .principal_by_subject(&oidc.issuer, "delta-pilot-sub")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        form(
            &nexus,
            &format!("/admin/principals/{}/disable", principal.id),
            &admin_cookie,
            &[("csrf", &csrf)],
        )
        .await
        .status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        get(&nexus, "/api/v1/pilots/workspaces", Some(&pilot_cookie))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // Public robots.txt disallows private pilot paths.
    let robots = text(get(&nexus, "/robots.txt", None).await).await;
    assert!(robots.contains("Disallow: /pilots"));
    assert!(robots.contains("Disallow: /phemus/pilot"));

    provider.abort();
}

#[tokio::test]
#[ignore = "requires a fresh disposable PostgreSQL database in NEXUS_TEST_DATABASE_URL"]
async fn postgres_pilot_workspaces_isolation_and_cli() {
    let url = std::env::var("NEXUS_TEST_DATABASE_URL").unwrap();
    let store = Arc::new(PgStore::connect(&url).await.unwrap());
    store.migrate().await.unwrap();

    let pilots = store.pilots().unwrap();
    let ws_a = pilots
        .upsert_workspace(
            None,
            PilotWorkspaceInput {
                slug: "pg-alpha".into(),
                title: "PG Alpha Pilot".into(),
                organization: "Alpha Inc".into(),
                status: "active".into(),
                onboarding_summary: "Postgres tenant A".into(),
                scope_notes: "Scope A".into(),
            },
            now(),
        )
        .await
        .unwrap();
    assert_eq!(ws_a.slug, "pg-alpha");
    pilots
        .upsert_workspace(
            None,
            PilotWorkspaceInput {
                slug: "pg-beta".into(),
                title: "PG Beta Pilot".into(),
                organization: "Beta Inc".into(),
                status: "active".into(),
                onboarding_summary: "Postgres tenant B".into(),
                scope_notes: "Scope B".into(),
            },
            now(),
        )
        .await
        .unwrap();

    pilots
        .bind_member(
            None,
            "pg-alpha",
            PilotMatchKind::Subject,
            "pg-pilot-a",
            "pilot",
            now(),
        )
        .await
        .unwrap();
    pilots
        .bind_member(
            None,
            "pg-beta",
            PilotMatchKind::Email,
            "pilot-b@beta.example",
            "pilot",
            now(),
        )
        .await
        .unwrap();

    pilots
        .put_deliverable(
            None,
            PilotDeliverableInput {
                workspace_slug: "pg-beta".into(),
                id: "beta-bundle".into(),
                title: "Beta Bundle".into(),
                summary: "Confidential".into(),
                filename: "beta.csv".into(),
                content_type: "text/csv".into(),
                data: b"metric,value\naccuracy,0.99\n".to_vec(),
            },
            now(),
        )
        .await
        .unwrap();

    // Pilot A sees ONLY pg-alpha and NEVER pg-beta or its deliverables.
    let a_workspaces = pilots
        .workspaces_for_principal("pg-pilot-a", None)
        .await
        .unwrap();
    assert_eq!(a_workspaces.len(), 1);
    assert_eq!(a_workspaces[0].slug, "pg-alpha");
    assert!(
        pilots
            .workspace_for_principal("pg-beta", "pg-pilot-a", None)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        pilots
            .deliverable_for_principal("pg-beta", "beta-bundle", "pg-pilot-a", None)
            .await
            .unwrap()
            .is_none()
    );

    // Pilot B (email-bound) sees ONLY pg-beta and its deliverable.
    let b_dl = pilots
        .deliverable_for_principal(
            "pg-beta",
            "beta-bundle",
            "pg-pilot-b-sub",
            Some("pilot-b@beta.example"),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(b_dl.data, b"metric,value\naccuracy,0.99\n");

    // Verify full HTTP roundtrip against PgStore too.
    let (oidc, provider) = mock_oidc().await;
    let nexus = app_with(
        store.clone(),
        &oidc,
        false,
        beloda_phemus_config(),
        RateLimit::default(),
    )
    .await;
    let (cookie_a, landing_a) = login_with_claims(
        &nexus,
        &oidc,
        "/auth/login",
        Some(CustomBrowserClaims {
            sub: "pg-pilot-a".into(),
            groups: vec!["phemus-users".into(), "phemus-pilot".into()],
            ..Default::default()
        }),
    )
    .await;
    assert_eq!(landing_a, "/pilots/workspace");
    assert_eq!(
        get(
            &nexus,
            "/api/v1/pilots/workspaces/pg-alpha",
            Some(&cookie_a)
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        get(&nexus, "/api/v1/pilots/workspaces/pg-beta", Some(&cookie_a))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get(&nexus, "/admin", Some(&cookie_a)).await.status(),
        StatusCode::FORBIDDEN
    );
    provider.abort();
}
