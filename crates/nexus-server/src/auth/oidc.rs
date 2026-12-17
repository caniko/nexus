use super::{AuthConfig, random};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{
    Algorithm, DecodingKey, Validation, decode,
    errors::ErrorKind,
    jwk::{Jwk, KeyAlgorithm, KeyOperations, PublicKeyUse},
};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;
use url::Url;

const KEY_TTL: Duration = Duration::from_secs(600);
const REFRESH_INTERVAL: Duration = Duration::from_secs(15);
pub(super) const STATE_TTL: Duration = Duration::from_secs(300);

#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    #[serde(default)]
    code_challenge_methods_supported: Vec<String>,
}

pub(crate) struct Pending {
    nonce: String,
    verifier: String,
    binding: String,
    expires: Instant,
    return_to: String,
    explicit_return_to: bool,
}

impl Pending {
    pub(crate) fn return_to(&self) -> &str {
        &self.return_to
    }

    pub(crate) fn explicit_return_to(&self) -> bool {
        self.explicit_return_to
    }
}

pub(crate) enum TakenPending {
    Missing,
    Expired,
    Live(Pending),
}

struct KeyCache {
    keys: HashMap<String, (Algorithm, DecodingKey)>,
    fetched: Instant,
    attempted: Option<Instant>,
}

pub(super) struct Oidc {
    client: reqwest::Client,
    authorize: Url,
    token: Url,
    jwks: Url,
    keys: Mutex<KeyCache>,
    pending: Mutex<HashMap<String, Pending>>,
}

#[derive(Deserialize)]
struct Header {
    kid: String,
    alg: Algorithm,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

impl Audience {
    fn contains(&self, expected: &str) -> bool {
        match self {
            Self::One(value) => value == expected,
            Self::Many(values) => values.iter().any(|a| a == expected),
        }
    }
    fn only(&self, expected: &str) -> bool {
        match self {
            Self::One(a) => a == expected,
            Self::Many(a) => a.len() == 1 && a[0] == expected,
        }
    }
}

#[derive(Deserialize)]
pub(super) struct Claims {
    iss: String,
    pub sub: String,
    pub exp: u64,
    nbf: Option<u64>,
    #[serde(default, deserialize_with = "present_claim")]
    aud: Option<Audience>,
    #[serde(default, deserialize_with = "present_claim")]
    azp: Option<String>,
    typ: Option<String>,
    cnf: Option<serde::de::IgnoredAny>,
    nonce: Option<String>,
    pub scope: Option<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub roles: Vec<String>,
    pub email: Option<String>,
    pub email_verified: Option<bool>,
}

impl Claims {
    pub fn verified_email(&self) -> Option<String> {
        (self.email_verified == Some(true))
            .then(|| {
                self.email
                    .as_deref()
                    .and_then(crate::db::pilots::normalize_verified_email)
            })
            .flatten()
    }
}

fn present_claim<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

async fn limited(response: reqwest::Response) -> Result<Value> {
    let mut response = response
        .error_for_status()
        .map_err(reqwest::Error::without_url)?;
    let mut result = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(reqwest::Error::without_url)?
    {
        ensure!(
            result.len() + chunk.len() <= 1024 * 1024,
            "OIDC response too large"
        );
        result.extend_from_slice(&chunk);
    }
    // Log only the outer parse error: serde's cause may include response data.
    nexus_core::parse_json(&result).map_err(|err| anyhow::anyhow!("invalid OIDC response: {err}"))
}

fn signing_algorithm(jwk: &Jwk) -> Option<Algorithm> {
    if jwk
        .common
        .public_key_use
        .as_ref()
        .is_some_and(|use_| *use_ != PublicKeyUse::Signature)
        || jwk
            .common
            .key_operations
            .as_ref()
            .is_some_and(|ops| !ops.contains(&KeyOperations::Verify))
    {
        return None;
    }
    Some(match jwk.common.key_algorithm? {
        KeyAlgorithm::RS256 => Algorithm::RS256,
        KeyAlgorithm::RS384 => Algorithm::RS384,
        KeyAlgorithm::RS512 => Algorithm::RS512,
        KeyAlgorithm::PS256 => Algorithm::PS256,
        KeyAlgorithm::PS384 => Algorithm::PS384,
        KeyAlgorithm::PS512 => Algorithm::PS512,
        KeyAlgorithm::ES256 => Algorithm::ES256,
        KeyAlgorithm::ES384 => Algorithm::ES384,
        KeyAlgorithm::EdDSA => Algorithm::EdDSA,
        _ => return None,
    })
}

impl Oidc {
    pub async fn discover(config: &AuthConfig, loopback: bool) -> Result<Self> {
        let issuer = nexus_core::endpoint(&config.issuer, loopback)?;
        ensure!(issuer.query().is_none(), "issuer cannot have a query");
        let discovery = format!(
            "{}/.well-known/openid-configuration",
            config.issuer.trim_end_matches('/')
        );
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(8))
            .build()?;
        let discovery: Discovery =
            serde_json::from_value(limited(client.get(discovery).send().await?).await?)?;
        ensure!(
            discovery.issuer == config.issuer,
            "discovered issuer does not exactly match NEXUS_OIDC_ISSUER"
        );
        ensure!(
            discovery.code_challenge_methods_supported.is_empty()
                || discovery
                    .code_challenge_methods_supported
                    .iter()
                    .any(|m| m == "S256"),
            "issuer does not support S256"
        );
        let endpoint = |raw: &str| -> Result<Url> {
            let url = nexus_core::endpoint(raw, loopback)?;
            ensure!(
                url.origin() == issuer.origin(),
                "OIDC endpoint must be on issuer origin"
            );
            Ok(url)
        };
        let jwks = endpoint(&discovery.jwks_uri)?;
        let keys = Self::fetch_keys(&client, &jwks).await?;
        Ok(Self {
            client,
            authorize: endpoint(&discovery.authorization_endpoint)?,
            token: endpoint(&discovery.token_endpoint)?,
            jwks,
            keys: Mutex::new(KeyCache {
                keys,
                fetched: Instant::now(),
                attempted: None,
            }),
            pending: Default::default(),
        })
    }

    async fn fetch_keys(
        client: &reqwest::Client,
        uri: &Url,
    ) -> Result<HashMap<String, (Algorithm, DecodingKey)>> {
        let response = client
            .get(uri.clone())
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        let doc = limited(response).await?;
        let rows = doc["keys"].as_array().context("missing JWKS keys")?;
        let mut keys = HashMap::new();
        let mut seen = std::collections::HashSet::new();
        for row in rows {
            let Some(kid) = row["kid"]
                .as_str()
                .filter(|s| !s.is_empty() && s.len() <= 128)
            else {
                continue;
            };
            ensure!(seen.insert(kid), "duplicate JWKS kid");
            let Ok(jwk) = serde_json::from_value::<Jwk>(row.clone()) else {
                continue;
            };
            let Some(alg) = signing_algorithm(&jwk) else {
                continue;
            };
            let key = DecodingKey::from_jwk(&jwk)?;
            keys.insert(kid.to_owned(), (alg, key));
        }
        ensure!(
            !keys.is_empty(),
            "issuer returned no supported public signing key"
        );
        Ok(keys)
    }

    async fn key(&self, kid: &str) -> Result<(Algorithm, DecodingKey)> {
        let mut cache = self.keys.lock().await;
        if cache.fetched.elapsed() < KEY_TTL
            && let Some(key) = cache.keys.get(kid)
        {
            return Ok(key.clone());
        }
        ensure!(
            cache
                .attempted
                .is_none_or(|t| t.elapsed() >= REFRESH_INTERVAL),
            "JWKS refresh throttled"
        );
        cache.attempted = Some(Instant::now());
        cache.keys = Self::fetch_keys(&self.client, &self.jwks).await?;
        cache.fetched = Instant::now();
        cache.keys.get(kid).cloned().context("unknown signing key")
    }

    async fn verify(&self, config: &AuthConfig, raw: &str) -> Result<Claims> {
        ensure!(
            !raw.is_empty() && raw.len() <= 16 * 1024,
            "invalid JWT size"
        );
        let mut parts = raw.split('.');
        let mut part = || -> Result<Value> {
            let bytes = URL_SAFE_NO_PAD
                .decode(parts.next().context("missing JWT part")?)
                .map_err(|_| anyhow::anyhow!("invalid JWT base64"))?;
            nexus_core::parse_json(&bytes).map_err(|err| anyhow::anyhow!("invalid JWT JSON: {err}"))
        };
        let header = part()?;
        ensure!(
            !header
                .as_object()
                .is_some_and(|h| h.contains_key("crit") || h.contains_key("b64")),
            "unsupported JOSE extension"
        );
        // Deserialization errors can quote untrusted token values.
        let header: Header = serde_json::from_value(header)
            .map_err(|err| anyhow::anyhow!("invalid JWT header: {:?}", err.classify()))?;
        let claims: Claims = serde_json::from_value(part()?)
            .map_err(|err| anyhow::anyhow!("invalid JWT claims: {:?}", err.classify()))?;
        ensure!(
            parts.next().is_some_and(|s| !s.is_empty())
                && parts.next().is_none()
                && !header.kid.is_empty()
                && header.kid.len() <= 128,
            "invalid JWT format"
        );
        let now = nexus_core::now() as u64;
        ensure!(
            claims.iss == config.issuer
                && claims.exp > now
                && claims.nbf.is_none_or(|v| v <= now)
                && !claims.sub.is_empty()
                && claims.sub.len() <= 512
                && !claims.sub.contains('\0'),
            "invalid principal or validity window"
        );
        let (algorithm, key) = self.key(&header.kid).await?;
        ensure!(algorithm == header.alg, "JWT algorithm does not match JWK");
        let mut policy = Validation::new(algorithm);
        policy.leeway = 0;
        policy.validate_nbf = true;
        policy.validate_aud = false; // Each consumer below pins its own client and signed token class.
        policy.set_issuer(&[&config.issuer]);
        decode::<serde::de::IgnoredAny>(raw, &key, &policy).map_err(|err| match err.kind() {
            ErrorKind::Base64(_) | ErrorKind::Json(_) | ErrorKind::Utf8(_) => {
                anyhow::anyhow!("invalid JWT encoding")
            }
            _ => anyhow::anyhow!(err),
        })?;
        Ok(claims)
    }

    pub async fn access(&self, config: &AuthConfig, raw: &str) -> Result<Claims> {
        let claims = self.verify(config, raw).await?;
        let aud = claims.aud.as_ref();
        ensure!(
            // Rauthy's signed typ can be Bearer even for sender-constrained
            // tokens, which this service must not accept without proof.
            claims.typ.as_deref() == Some("Bearer")
                && claims.cnf.is_none()
                && aud.map_or_else(
                    || claims.azp.as_deref() == Some(&config.upload_client_id),
                    |a| a.contains(&config.upload_client_id),
                )
                && !aud.is_some_and(|a| a.contains(&config.web_client_id))
                && claims
                    .azp
                    .as_deref()
                    .is_none_or(|azp| azp == config.upload_client_id)
                && claims
                    .scope
                    .as_deref()
                    .is_some_and(|scope| scope.split(' ').any(|s| s == config.upload_scope)),
            "not an upload-client scoped Rauthy access token"
        );
        Ok(claims)
    }

    pub async fn begin(
        &self,
        config: &AuthConfig,
        existing_binding: Option<&str>,
        return_to: String,
        explicit_return_to: bool,
    ) -> Result<(Url, String)> {
        let mut pending = self.pending.lock().await;
        let now = Instant::now();
        pending.retain(|_, p| now < p.expires);
        let state = random()?;
        let nonce = random()?;
        let verifier = random()?;
        let prior = existing_binding.and_then(|existing| {
            pending
                .extract_if(|_, p| bool::from(p.binding.as_bytes().ct_eq(existing.as_bytes())))
                .next()
        });
        let binding = if let Some((_, prior)) = prior {
            prior.binding
        } else {
            ensure!(pending.len() < 1024, "OIDC login queue full");
            random()?
        };
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let mut url = self.authorize.clone();
        url.query_pairs_mut().extend_pairs([
            ("response_type", "code"),
            ("client_id", config.web_client_id.as_str()),
            ("redirect_uri", config.redirect.as_str()),
            ("scope", config.web_scopes.as_str()),
            ("state", &state),
            ("nonce", &nonce),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ]);
        pending.insert(
            state,
            Pending {
                nonce,
                verifier,
                binding: binding.clone(),
                expires: now + STATE_TTL,
                return_to,
                explicit_return_to,
            },
        );
        Ok((url, binding))
    }

    pub(super) async fn take_pending(&self, state: &str, binding: &str) -> TakenPending {
        let mut pending = self.pending.lock().await;
        if !pending
            .get(state)
            .is_some_and(|p| bool::from(p.binding.as_bytes().ct_eq(binding.as_bytes())))
        {
            return TakenPending::Missing;
        }
        match pending.remove(state) {
            Some(entry) if Instant::now() < entry.expires => TakenPending::Live(entry),
            Some(_) => TakenPending::Expired,
            None => unreachable!("pending state was checked under the same lock"),
        }
    }

    pub async fn callback(
        &self,
        config: &AuthConfig,
        code: &str,
        pending: &Pending,
    ) -> Result<Claims> {
        let mut params = vec![
            ("grant_type", "authorization_code"),
            ("client_id", config.web_client_id.as_str()),
            ("redirect_uri", config.redirect.as_str()),
            ("code", code),
            ("code_verifier", &pending.verifier),
        ];
        if let Some(secret) = &config.web_client_secret {
            params.push(("client_secret", secret));
        }
        let response = limited(
            self.client
                .post(self.token.clone())
                .form(&params)
                .send()
                .await
                .map_err(reqwest::Error::without_url)?,
        )
        .await?;
        let id_token = response["id_token"].as_str().context("missing ID token")?;
        let claims = self.verify(config, id_token).await?;
        ensure!(
            claims
                .aud
                .as_ref()
                .is_some_and(|a| a.only(&config.web_client_id))
                && claims
                    .azp
                    .as_deref()
                    .is_none_or(|azp| azp == config.web_client_id)
                && claims
                    .typ
                    .as_deref()
                    .is_none_or(|typ| matches!(typ, "Id" | "ID" | "IDToken"))
                && claims.nonce.as_deref() == Some(pending.nonce.as_str()),
            "ID token audience, class or nonce mismatch"
        );
        Ok(claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn full_login_queue_replaces_a_live_binding_and_rotates_credentials() {
        let now = Instant::now();
        let endpoint = Url::parse("https://oidc.example").unwrap();
        let config = AuthConfig {
            token_prefix: "nexus".into(),
            issuer: endpoint.to_string(),
            web_client_id: "web".into(),
            web_scopes: "openid groups".into(),
            upload_client_id: "upload".into(),
            upload_scope: "upload".into(),
            web_client_secret: None,
            redirect: endpoint.join("auth/callback").unwrap(),
            session_key: Vec::new(),
            insecure_cookies: false,
            reviewer_group: "reviewers".into(),
            pilot_group: "phemus-pilot".into(),
            pilot_base_group: "phemus-users".into(),
            admin_subjects: Default::default(),
        };
        let entry = |i, expires| Pending {
            nonce: "old-nonce".into(),
            verifier: "old-verifier".into(),
            binding: format!("binding-{i}"),
            expires,
            return_to: "/".into(),
            explicit_return_to: false,
        };
        let oidc = Oidc {
            client: reqwest::Client::new(),
            authorize: endpoint.clone(),
            token: endpoint.clone(),
            jwks: endpoint,
            keys: Mutex::new(KeyCache {
                keys: HashMap::new(),
                fetched: now,
                attempted: None,
            }),
            pending: Mutex::new(
                (0..1024)
                    .map(|i| (format!("state-{i}"), entry(i, now + STATE_TTL / 2)))
                    .chain([("expired".into(), entry(1024, now))])
                    .collect(),
            ),
        };

        for binding in [None, Some("unknown"), Some("binding-1024")] {
            let error = oidc
                .begin(&config, binding, "/".into(), false)
                .await
                .unwrap_err();
            assert_eq!(error.to_string(), "OIDC login queue full");
        }
        let (url, binding) = oidc
            .begin(&config, Some("binding-0"), "/admin/sorrel".into(), true)
            .await
            .unwrap();
        assert_eq!(binding, "binding-0");
        assert_eq!(oidc.pending.lock().await.len(), 1024);
        assert!(matches!(
            oidc.take_pending("state-0", &binding).await,
            TakenPending::Missing
        ));
        let query: HashMap<_, _> = url.query_pairs().collect();
        let TakenPending::Live(replacement) = oidc.take_pending(&query["state"], &binding).await
        else {
            panic!("expected replacement state");
        };
        assert_ne!(replacement.nonce, "old-nonce");
        assert_eq!(replacement.nonce, query["nonce"]);
        assert_ne!(replacement.verifier, "old-verifier");
        assert_eq!(
            URL_SAFE_NO_PAD.encode(Sha256::digest(replacement.verifier.as_bytes())),
            query["code_challenge"]
        );
        assert!(replacement.expires >= now + STATE_TTL);
        assert_eq!(replacement.return_to(), "/admin/sorrel");
    }

    #[tokio::test]
    async fn take_pending_consumes_only_matching_bindings_and_distinguishes_expiry() {
        let now = Instant::now();
        let entry = |expires| Pending {
            nonce: "nonce".into(),
            verifier: "verifier".into(),
            binding: "bound".into(),
            expires,
            return_to: "/admin/sorrel?state=pending".into(),
            explicit_return_to: true,
        };
        let endpoint = Url::parse("https://oidc.example").unwrap();
        let oidc = Oidc {
            client: reqwest::Client::new(),
            authorize: endpoint.clone(),
            token: endpoint.clone(),
            jwks: endpoint,
            keys: Mutex::new(KeyCache {
                keys: HashMap::new(),
                fetched: now,
                attempted: None,
            }),
            pending: Mutex::new(HashMap::from([
                ("expired".into(), entry(now - Duration::from_secs(1))),
                ("live".into(), entry(now + STATE_TTL)),
            ])),
        };

        for state in ["expired", "live"] {
            assert!(matches!(
                oidc.take_pending(state, "wrong").await,
                TakenPending::Missing
            ));
        }
        assert!(matches!(
            oidc.take_pending("expired", "bound").await,
            TakenPending::Expired
        ));
        let TakenPending::Live(pending) = oidc.take_pending("live", "bound").await else {
            panic!("expected matching live state");
        };
        assert_eq!(pending.return_to(), "/admin/sorrel?state=pending");
        for state in ["expired", "live"] {
            assert!(matches!(
                oidc.take_pending(state, "bound").await,
                TakenPending::Missing
            ));
        }
    }
}
