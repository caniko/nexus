use axum::{
    Form, Json, Router,
    extract::State,
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use nexus_core::{Upload, bundle::Files, canonical_json_bytes, now, sha256};
use nexus_server::{
    auth::{Auth, AuthConfig},
    db::NexusStore,
    web::{App, router},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashMap},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};
use tokio::{net::TcpListener, task::JoinHandle};

#[derive(Clone, Default)]
pub struct CustomBrowserClaims {
    pub sub: String,
    pub groups: Vec<String>,
    pub roles: Vec<String>,
    pub email: Option<String>,
    pub email_verified: Option<bool>,
}

pub struct Mock {
    pub issuer: String,
    pub exchange_count: AtomicUsize,
    pub jwks_count: AtomicUsize,
    pub device_polls: AtomicUsize,
    pub alternate_uploader: AtomicBool,
    pub ordinary_browser: AtomicBool,
    pub alternate_reviewer: AtomicBool,
    pub custom_browser: Mutex<Option<CustomBrowserClaims>>,
    pub requested_scopes: Mutex<Vec<String>>,
    pub nonce: Mutex<Option<(String, String)>>,
    pub stalled_exchange: tokio::sync::Notify,
}

impl Mock {
    pub fn jwt(&self, change: impl FnOnce(&mut Value)) -> String {
        self.jwt_for("live", change)
    }

    pub fn jwt_for(&self, kid: &str, change: impl FnOnce(&mut Value)) -> String {
        let mut claims = json!({"iss":self.issuer,"sub":"test-person","exp":now()+300,"nbf":now()-1,
            "typ":"Bearer","aud":"nexus-upload","azp":"nexus-upload","scope":"openid reviews:write"});
        change(&mut claims);
        // RFC 8032 test vector #1 (public test key, never used outside tests).
        let key = hex::decode("302e020100300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60").unwrap();
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some(kid.to_owned());
        encode(&header, &claims, &EncodingKey::from_ed_der(&key)).unwrap()
    }
}

async fn discovery(State(s): State<Arc<Mock>>) -> Json<Value> {
    Json(
        json!({"issuer":s.issuer,"authorization_endpoint":format!("{}authorize",s.issuer),
        "token_endpoint":format!("{}token",s.issuer),"jwks_uri":format!("{}jwks",s.issuer),
        "device_authorization_endpoint":format!("{}device",s.issuer),"code_challenge_methods_supported":["S256"]}),
    )
}
async fn jwks(State(s): State<Arc<Mock>>) -> Json<Value> {
    let key = URL_SAFE_NO_PAD.encode(
        hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a").unwrap(),
    );
    let count = s.jwks_count.fetch_add(1, Ordering::Relaxed);
    let mut keys = vec![json!({"kty":"OKP","crv":"Ed25519","alg":"EdDSA","kid":"live","x":key})];
    if count > 0 {
        keys.push(json!({"kty":"OKP","crv":"Ed25519","alg":"EdDSA","kid":"rotated","x":key}));
    }
    Json(json!({"keys":keys}))
}
async fn exchange(
    State(s): State<Arc<Mock>>,
    Form(form): Form<HashMap<String, String>>,
) -> impl IntoResponse {
    if form["grant_type"] == "urn:ietf:params:oauth:grant-type:device_code" {
        assert_eq!(form["client_id"], "nexus-upload");
        assert_eq!(form["device_code"], "mock-device-secret");
        s.device_polls.fetch_add(1, Ordering::Relaxed);
        let token = s.jwt(|claims| {
            if s.alternate_uploader.load(Ordering::Relaxed) {
                claims["sub"] = json!("second-uploader");
            }
        });
        return (
            StatusCode::OK,
            Json(json!({"access_token":token,"token_type":"Bearer","expires_in":300})),
        );
    }
    assert_eq!(form["grant_type"], "authorization_code");
    assert_eq!(form["client_id"], "nexus-web");
    s.exchange_count.fetch_add(1, Ordering::Relaxed);
    if form["code"] == "stall-exchange" {
        s.stalled_exchange.notify_one();
        std::future::pending::<()>().await;
    }
    let guard = s.nonce.lock().unwrap();
    let (nonce, challenge) = guard.as_ref().unwrap();
    assert_eq!(
        &URL_SAFE_NO_PAD.encode(Sha256::digest(form["code_verifier"].as_bytes())),
        challenge
    );
    if form["code"] == "exchange-failure" {
        return (
            StatusCode::BAD_GATEWAY,
            Json(json!({"error":"server_error"})),
        );
    }
    assert_eq!(form["code"], "mock-web-code");
    let id = s.jwt(|c| {
        c["aud"] = json!("nexus-web");
        c["azp"] = json!("nexus-web");
        c["typ"] = json!("Id");
        c["nonce"] = json!(nonce);
        let requested_scopes = s.requested_scopes.lock().unwrap().clone();
        let email_requested = requested_scopes.iter().any(|scope| scope == "email");
        if let Some(custom) = s.custom_browser.lock().unwrap().clone() {
            c["sub"] = json!(custom.sub);
            c["groups"] = json!(custom.groups);
            if !custom.roles.is_empty() {
                c["roles"] = json!(custom.roles);
            }
            if email_requested {
                if let Some(email) = custom.email {
                    c["email"] = json!(email);
                }
                if let Some(verified) = custom.email_verified {
                    c["email_verified"] = json!(verified);
                }
            }
        } else if s.ordinary_browser.load(Ordering::Relaxed) {
            c["sub"] = json!("ordinary-person");
            c["groups"] = json!([]);
        } else {
            if s.alternate_reviewer.load(Ordering::Relaxed) {
                c["sub"] = json!("alternate-reviewer");
            }
            c["groups"] = json!(["nexus-reviewers"]);
        }
    });
    (StatusCode::OK, Json(json!({"id_token":id})))
}
async fn device(
    State(s): State<Arc<Mock>>,
    Form(form): Form<HashMap<String, String>>,
) -> Json<Value> {
    assert_eq!(form["client_id"], "nexus-upload");
    assert_eq!(form["scope"], "openid reviews:write");
    Json(
        json!({"device_code":"mock-device-secret","user_code":"ABCD-1234",
        "verification_uri":format!("{}verify",s.issuer),"expires_in":30,"interval":1}),
    )
}

pub async fn mock_oidc() -> (Arc<Mock>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let state = Arc::new(Mock {
        issuer: format!("http://{}/auth/v1/", listener.local_addr().unwrap()),
        exchange_count: AtomicUsize::new(0),
        jwks_count: AtomicUsize::new(0),
        device_polls: AtomicUsize::new(0),
        alternate_uploader: AtomicBool::new(false),
        ordinary_browser: AtomicBool::new(false),
        alternate_reviewer: AtomicBool::new(false),
        custom_browser: Mutex::new(None),
        requested_scopes: Mutex::new(Vec::new()),
        nonce: Mutex::new(None),
        stalled_exchange: tokio::sync::Notify::new(),
    });
    let handler = Router::new()
        .route("/auth/v1/.well-known/openid-configuration", get(discovery))
        .route("/auth/v1/jwks", get(jwks))
        .route("/auth/v1/token", post(exchange))
        .route("/auth/v1/device", post(device))
        .with_state(state.clone());
    (
        state,
        tokio::spawn(async move { axum::serve(listener, handler).await.unwrap() }),
    )
}

pub static REVIEWS: std::sync::LazyLock<nexus_core::TrackConfig> =
    std::sync::LazyLock::new(|| track("reviews", nexus_core::TrackKind::Dandi, true));
pub static AUDITS: std::sync::LazyLock<nexus_core::TrackConfig> =
    std::sync::LazyLock::new(|| track("audits", nexus_core::TrackKind::Audit, false));

pub fn track(id: &str, kind: nexus_core::TrackKind, disclosure: bool) -> nexus_core::TrackConfig {
    nexus_core::TrackConfig {
        id: id.into(),
        kind,
        title: id.into(),
        short_title: id.into(),
        description: format!("Evidence for {id}"),
        project_url: None,
        enabled: true,
        disclosure,
        required_files: vec![],
        optional_kinds: vec![],
        metric_tables: vec![],
    }
}

pub async fn app(store: Arc<dyn NexusStore>, oidc: &Mock, secure: bool) -> Router {
    app_with(
        store,
        oidc,
        secure,
        nexus_core::NexusConfig::default(),
        nexus_server::web::RateLimit::default(),
    )
    .await
}

pub async fn app_with(
    store: Arc<dyn NexusStore>,
    oidc: &Mock,
    secure: bool,
    config: nexus_core::NexusConfig,
    rate_limit: nexus_server::web::RateLimit,
) -> Router {
    router(configured_app(store, oidc, secure, config, rate_limit).await)
}

pub async fn configured_app(
    store: Arc<dyn NexusStore>,
    oidc: &Mock,
    secure: bool,
    config: nexus_core::NexusConfig,
    rate_limit: nexus_server::web::RateLimit,
) -> App {
    let mut auth = Auth::new(
        AuthConfig {
            token_prefix: config.site.token_prefix.clone(),
            issuer: oidc.issuer.clone(),
            web_client_id: "nexus-web".into(),
            web_scopes: config.auth.web_scopes.clone(),
            upload_client_id: "nexus-upload".into(),
            upload_scope: "reviews:write".into(),
            web_client_secret: None,
            redirect: "http://127.0.0.1:8780/auth/callback".parse().unwrap(),
            reviewer_group: "nexus-reviewers".into(),
            pilot_group: config.auth.pilot_group.clone(),
            pilot_base_group: config.auth.pilot_base_group.clone(),
            admin_subjects: BTreeSet::from_iter(
                std::iter::once("test-person".into())
                    .chain(config.auth.admin_subjects.iter().cloned()),
            ),
            session_key: vec![193; 48],
            insecure_cookies: true,
        },
        store.clone(),
    )
    .await
    .unwrap();
    // Only the mock issuer uses HTTP. Assert secure production cookie construction
    // via the in-process transport, without teaching production to trust mock TLS.
    auth.config.insecure_cookies = !secure;
    if secure {
        auth.config.redirect = "https://nexus.example.org/auth/callback".parse().unwrap();
    }
    App::new(store, auth, config, rate_limit).unwrap()
}

pub fn review_doc(dandiset: &str, files: &Files, report_has_html: bool) -> Value {
    let manifest: Vec<_> = files.iter().map(|(p, b)| json!({"path":p, "sha256":sha256(b), "size_bytes":b.len(),
        "kind": if p == "report.md" {"report_md"} else if p.ends_with(".html") {"report_html"} else {"other"}})).collect();
    let mut doc = json!({
        "schema_version":"1", "dandiset":{"id":dandiset,"version":"0.261001.1234","name":"An example"},
        "created_at":"2026-10-04T21:00:01Z", "mode":"human", "contributor":{"name":"Test"},
        "sorrel":{"version":"01","rev":"abcdef"}, "skill_rev":"abcdef",
        "thresholds":{"rp_contamination_lo95_max":0.1,"srp_contamination_upper_max":0.1,
            "isi_violation_rate_max_hz":0.5,"presence_ratio_min":0.7,"amplitude_cutoff_max":0.1,
            "epoch_rate_ratio_min":0.25,"epoch_amp_ratio_min":0.5,"drift_correlation_max":0.5},
        "asset_selection":{"policy":"all","n_assets_total":2,"n_nwb_assets":2},
        "assets":[{"asset_id":"asset-one", "path":"one.nwb","size_bytes":40,"encoding":"hdf5",
            "open_status":"ok","pin_verification":"published_version","evidence_level":"spike_times",
            "units_before":10, "good_before":10,"n_good_rp_contaminated":2},
            {"asset_id":"asset-two", "path":"two.nwb","size_bytes":50,"encoding":"hdf5",
            "open_status":"ok","pin_verification":"published_version","evidence_level":"spike_times",
            "units_before":100, "good_before":100,"n_good_rp_screened":7}],
        "files":manifest,"models":[],"findings":[],"improvements":[],
    });
    if report_has_html {
        doc["findings"] = json!([{"id":"f01","code":"meta.no_quality_labels", "severity":"minor","scope":"dandiset",
            "statement_md":"Verified statement","human_verified":true,
            "evidence":[{"artifact_sha256":sha256(&files["artifacts/report.html"]),"pointer":"#evidence"}]}]);
    }
    doc
}

pub fn review_fixture(dandiset: &str) -> Upload {
    let files = Files::from([
        ("report.md".into(), b"# Test report\n\n<script>alert('raw html')</script>\n\n[unsafe](javascript:alert%281%29)\n".to_vec()),
        ("artifacts/report.html".into(), b"<h1 id=\"evidence\">Test</h1><script>alert(1)</script>".to_vec()),
    ]);
    Upload {
        doc: review_doc(dandiset, &files, true),
        files,
    }
}

pub fn audit_fixture() -> Upload {
    let files = Files::from([("report.md".into(), b"# Audit summary.\n".to_vec())]);
    let listed: Vec<_> = files
        .iter()
        .map(|(p, b)| {
            json!({"path":p,"sha256":sha256(b),"size_bytes":b.len(),
        "kind": if p == "report.md" {"report_md"} else {"metrics_csv"}})
        })
        .collect();
    Upload {
        doc: json!({"schema_version":"1","title":"Audit fixture","created_at":"2026-10-04T21:00:01Z",
        "files":listed,"unique_metadata":{"sample":"demo"}}),
        files,
    }
}

pub fn id(doc: &Value) -> String {
    sha256(&canonical_json_bytes(doc).unwrap())
}

pub fn wire(key: &str, upload: &Upload) -> Value {
    let files = upload
        .files
        .iter()
        .map(|(p, b)| (p.clone(), Value::String(STANDARD.encode(b))))
        .collect::<serde_json::Map<String, Value>>();
    json!({(key):upload.doc,"files":files})
}

pub fn metadata(extra: Value) -> Value {
    json!({"schema_version":"1","dandiset_id":"000123","name":"Pinned metadata","updated_at":"2026-10-04T21:00:00Z",
        "dandi_raw_metadata":{"name":"verbatim","n":12345678901234567u64},"unique_metadata":extra})
}

// Minimal Phase-1 projection of the real 000006/0.220126.1855 DANDI
// metadata and asset listing. All 53 entries are .nwb blobs (no Zarr).
pub const SPARSE_000006: &str = include_str!("../fixtures/000006.dandiset.json");
