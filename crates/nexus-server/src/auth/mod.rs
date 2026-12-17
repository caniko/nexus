mod oidc;

pub use crate::db::WORKLOAD_PRINCIPAL_ISSUER;
use crate::{
    db::{Credential, NexusStore, Principal, Session, StoreError, Token},
    web::Error,
};
use anyhow::{Context, Result, ensure};
use axum::http::{HeaderMap, HeaderValue, header};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use nexus_core::{now, sha256};
pub(crate) use oidc::TakenPending;
use serde::Serialize;
use sha2::Sha256;
use std::{collections::BTreeSet, sync::Arc, time::Duration};
use subtle::ConstantTimeEq;
use url::Url;

const SESSION_TTL: i64 = 8 * 3600;
const OIDC_CALLBACK_TIMEOUT: Duration = Duration::from_secs(7);
const TOKEN_TOUCH_INTERVAL: i64 = 60;
const TOKEN_TOUCH_TIMEOUT: Duration = Duration::from_millis(250);

pub(crate) fn sanitize_explicit_return_to(raw: Option<&str>) -> Option<String> {
    let auth_route = |path: &str| {
        ["/auth/login", "/auth/callback", "/auth/logout"]
            .iter()
            .any(|route| {
                path.strip_prefix(route)
                    .is_some_and(|tail| tail.is_empty() || tail.starts_with(['/', '?', '#']))
            })
    };
    if let Some(path) = raw
        && path.len() <= 2048
        && path.starts_with('/')
        && !path.starts_with("//")
        && !path.bytes().any(|b| b == b'\\' || b.is_ascii_control())
        && !auth_route(path)
        // Browsers resolve dot segments before making the request.
        && Url::parse(&format!("https://nexus.invalid{path}"))
            .is_ok_and(|url| !auth_route(url.path()))
    {
        Some(path.to_owned())
    } else {
        None
    }
}

pub(crate) fn sanitize_return_to(raw: Option<&str>) -> String {
    sanitize_explicit_return_to(raw).unwrap_or_else(|| "/".to_owned())
}

pub struct AuthConfig {
    pub token_prefix: String,
    pub issuer: String,
    pub web_client_id: String,
    pub web_scopes: String,
    pub upload_client_id: String,
    pub upload_scope: String,
    pub web_client_secret: Option<String>,
    pub redirect: Url,
    pub session_key: Vec<u8>,
    pub insecure_cookies: bool,
    pub reviewer_group: String,
    pub pilot_group: String,
    pub pilot_base_group: String,
    pub admin_subjects: BTreeSet<String>,
}

pub struct Auth {
    pub config: AuthConfig,
    oidc: oidc::Oidc,
    mac: Hmac<Sha256>,
    store: Arc<dyn NexusStore>,
}

#[derive(Debug, Serialize)]
pub struct Actor {
    pub principal_id: String,
    #[serde(skip)]
    pub(crate) token_id: Option<String>,
    #[serde(skip)]
    token_expires_at: Option<i64>,
    pub auth_kind: &'static str,
    pub scopes: Vec<String>,
    pub track_scope: Option<Vec<String>>,
    pub subject_allowlist: Option<Vec<String>>,
}

impl Actor {
    pub fn credential(&self) -> Credential<'_> {
        Credential {
            token_id: self.token_id.as_deref(),
            token_expires_at: self.token_expires_at,
            ..Credential::principal(&self.principal_id)
        }
    }

    pub fn permits_track(&self, track_id: &str) -> bool {
        crate::db::permits(self.track_scope.as_deref(), Some(track_id))
    }

    pub fn permits_subject(&self, subject: Option<&str>) -> bool {
        crate::db::permits(self.subject_allowlist.as_deref(), subject)
    }
}

pub struct Browser {
    pub principal: Principal,
    pub session: Session,
    pub admin: bool,
}

impl Browser {
    pub(crate) fn credential(&self) -> Credential<'_> {
        Credential {
            session_id: Some(&self.session.id),
            ..Credential::principal(&self.principal.id)
        }
    }

    pub fn reviewer(&self) -> bool {
        self.admin || self.session.reviewer
    }

    pub fn pilot(&self) -> bool {
        self.session.pilot
    }

    pub fn phemus_user(&self) -> bool {
        self.session.phemus_user
    }

    pub fn pilot_workspace_access(&self) -> bool {
        self.admin || self.session.pilot
    }

    pub fn default_landing(&self) -> &'static str {
        if self.session.pilot && !self.reviewer() {
            "/pilots/workspace"
        } else {
            "/"
        }
    }

    pub fn csrf(&self, supplied: &str) -> Result<(), Error> {
        if bool::from(self.session.csrf.as_bytes().ct_eq(supplied.as_bytes())) {
            Ok(())
        } else {
            Err(Error::Forbidden)
        }
    }
}

pub(super) fn random() -> Result<String> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).context("OS random source unavailable")?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn encoded_32(value: &str) -> bool {
    value.len() == 43
        && URL_SAFE_NO_PAD
            .decode(value)
            .is_ok_and(|bytes| bytes.len() == 32)
}

pub(crate) fn token_scope_item(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

pub(crate) fn generate_token(prefix: &str) -> Result<(String, String, String)> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).context("OS random source unavailable")?;
    let id = hex::encode(bytes);
    let secret = random()?;
    let digest = sha256(secret.as_bytes());
    let formatted = format!("{prefix}{id}_{secret}");
    Ok((id, digest, formatted))
}

pub(crate) fn token_claim<'a>(prefix: &str, raw: &'a str) -> Option<(&'a str, String)> {
    let (found_prefix, id, digest) = any_token_claim(raw)?;
    (found_prefix == prefix).then_some((id, digest))
}

pub(crate) fn any_token_claim(raw: &str) -> Option<(&str, &str, String)> {
    // Split off the fixed suffix: both the prefix and the secret can contain `_`.
    const SUFFIX_LEN: usize = 32 + 1 + 43;
    if !raw.is_ascii() || raw.len() <= SUFFIX_LEN {
        return None;
    }
    let (prefix, suffix) = raw.split_at(raw.len() - SUFFIX_LEN);
    let (id, rest) = suffix.split_at(32);
    let secret = rest.strip_prefix('_')?;
    (prefix
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && id.bytes().all(|b| b.is_ascii_hexdigit())
        && encoded_32(secret))
    .then(|| (prefix, id, sha256(secret.as_bytes())))
}

pub(crate) fn token_matches(left: &str, right: &str) -> bool {
    bool::from(left.as_bytes().ct_eq(right.as_bytes()))
}

fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut found = None;
    for value in headers.get_all(header::COOKIE) {
        for member in value.to_str().ok()?.split(';') {
            if let Some((key, val)) = member.trim().split_once('=')
                && key == name
            {
                if found.is_some() {
                    return None;
                }
                found = Some(val);
            }
        }
    }
    found
}

impl Auth {
    pub async fn new(config: AuthConfig, store: Arc<dyn NexusStore>) -> Result<Self> {
        ensure!(
            config.session_key.len() >= 32,
            "session signing key must be at least 32 bytes"
        );
        ensure!(
            !config.web_client_id.is_empty()
                && !config.upload_client_id.is_empty()
                && config.web_client_id != config.upload_client_id,
            "OIDC web and upload clients must be distinct"
        );
        let web_scopes: Vec<_> = config.web_scopes.split_whitespace().collect();
        ensure!(
            !config.upload_scope.is_empty()
                && config.upload_scope.bytes().all(|b| b.is_ascii_graphic())
                && web_scopes.contains(&"openid")
                && web_scopes
                    .iter()
                    .all(|scope| scope.bytes().all(|b| b.is_ascii_graphic()))
                && !config.reviewer_group.trim().is_empty()
                && !config.pilot_group.trim().is_empty()
                && !config.pilot_base_group.trim().is_empty(),
            "invalid authorization configuration"
        );
        nexus_core::endpoint(config.redirect.as_str(), config.insecure_cookies)?;
        ensure!(
            config.redirect.path() == "/auth/callback" && config.redirect.query().is_none(),
            "OIDC callback must end with /auth/callback"
        );
        let dev = config.insecure_cookies;
        ensure!(
            !dev || (config.redirect.scheme() == "http"
                && config.redirect.host_str() == Some("127.0.0.1")),
            "insecure cookies require a 127.0.0.1 HTTP callback"
        );
        let oidc = oidc::Oidc::discover(&config, dev).await?;
        let mac = Hmac::new_from_slice(&config.session_key)?;
        let config = AuthConfig {
            session_key: Vec::new(),
            ..config
        };
        Ok(Self {
            oidc,
            config,
            mac,
            store,
        })
    }

    fn session_name(&self) -> &'static str {
        if self.config.insecure_cookies {
            "nexus_dev_session"
        } else {
            "__Host-nexus_session"
        }
    }

    fn binding_name(&self) -> &'static str {
        if self.config.insecure_cookies {
            "nexus_dev_oidc"
        } else {
            "__Host-nexus_oidc"
        }
    }

    fn header_cookie(&self, name: &str, value: &str, age: i64) -> HeaderValue {
        let secure = if self.config.insecure_cookies {
            ""
        } else {
            "; Secure"
        };
        HeaderValue::from_str(&format!(
            "{name}={value}; Path=/; Max-Age={age}; HttpOnly; SameSite=Lax{secure}"
        ))
        .expect("only internal cookie names and values")
    }

    pub fn clear_session(&self) -> HeaderValue {
        self.header_cookie(self.session_name(), "", 0)
    }
    pub fn clear_binding(&self) -> HeaderValue {
        self.header_cookie(self.binding_name(), "", 0)
    }

    pub(crate) fn has_session_cookie(&self, headers: &HeaderMap) -> bool {
        headers
            .get_all(header::COOKIE)
            .iter()
            .flat_map(|value| value.as_bytes().split(|&b| b == b';'))
            .any(|member| {
                member
                    .trim_ascii_start()
                    .strip_prefix(self.session_name().as_bytes())
                    .is_some_and(|tail| tail.starts_with(b"="))
            })
    }

    pub async fn begin(
        &self,
        headers: &HeaderMap,
        return_to: String,
        explicit_return_to: bool,
    ) -> Result<(Url, HeaderValue), Error> {
        let (url, binding) = self
            .oidc
            .begin(
                &self.config,
                self.binding(headers),
                return_to,
                explicit_return_to,
            )
            .await
            .map_err(|err| {
                tracing::error!(error = ?err, "could not start OIDC login");
                Error::Unavailable
            })?;
        Ok((
            url,
            self.header_cookie(
                self.binding_name(),
                &binding,
                oidc::STATE_TTL.as_secs() as i64,
            ),
        ))
    }

    fn binding<'a>(&self, headers: &'a HeaderMap) -> Option<&'a str> {
        cookie(headers, self.binding_name()).filter(|b| encoded_32(b))
    }

    pub(crate) async fn take_login(
        &self,
        headers: &HeaderMap,
        state: Option<&str>,
    ) -> TakenPending {
        let (Some(state), Some(binding)) = (
            state.filter(|state| state.len() == 43),
            self.binding(headers),
        ) else {
            return TakenPending::Missing;
        };
        // Consume under the same mutex used for binding lookup, before any exchange.
        self.oidc.take_pending(state, binding).await
    }

    pub(crate) async fn callback(
        &self,
        headers: &HeaderMap,
        code: &str,
        pending: &oidc::Pending,
    ) -> Result<(HeaderValue, String), Error> {
        let claims = tokio::time::timeout(
            OIDC_CALLBACK_TIMEOUT,
            self.oidc.callback(&self.config, code, pending),
        )
        .await
        .map_err(|_| {
            tracing::warn!("OIDC callback exceeded provider deadline");
            Error::Unavailable
        })?
        .map_err(|err| {
            tracing::debug!(error = ?err, "OIDC callback failed");
            Error::Unauthorized
        })?;
        let principal = self
            .store
            .provision_principal(
                &random().map_err(Error::internal)?,
                &self.config.issuer,
                &claims.sub,
            )
            .await?;
        if principal.disabled_at.is_some() || principal.issuer == WORKLOAD_PRINCIPAL_ISSUER {
            return Err(Error::Unauthorized);
        }
        let raw = random().map_err(Error::internal)?;
        let mut mac = self.mac.clone();
        mac.update(raw.as_bytes());
        let signature = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        let now = now();
        let admin = self.config.admin_subjects.contains(&principal.subject);
        let reviewer = claims.groups.contains(&self.config.reviewer_group);
        let pilot = claims.groups.contains(&self.config.pilot_group)
            || claims.roles.contains(&self.config.pilot_group);
        let phemus_user = claims.groups.contains(&self.config.pilot_base_group) || pilot;
        let verified_email = claims.verified_email();
        self.store
            .create_session(
                Session {
                    id: sha256(raw.as_bytes()),
                    principal_id: principal.id,
                    csrf: random().map_err(Error::internal)?,
                    reviewer,
                    pilot,
                    phemus_user,
                    verified_email,
                    expires_at: now + SESSION_TTL,
                },
                now,
            )
            .await?;
        if let Some(previous) = self.session_id(headers) {
            self.store.delete_session(&previous).await?;
        }
        let landing = if pending.explicit_return_to() {
            sanitize_return_to(Some(pending.return_to()))
        } else if pilot && !reviewer && !admin {
            "/pilots/workspace".to_owned()
        } else {
            "/".to_owned()
        };
        Ok((
            self.header_cookie(
                self.session_name(),
                &format!("{raw}.{signature}"),
                SESSION_TTL,
            ),
            landing,
        ))
    }

    fn session_id(&self, headers: &HeaderMap) -> Option<String> {
        let (raw, signature) = cookie(headers, self.session_name())?.split_once('.')?;
        if !encoded_32(raw) || !encoded_32(signature) {
            return None;
        }
        let mut mac = self.mac.clone();
        mac.update(raw.as_bytes());
        mac.verify_slice(&URL_SAFE_NO_PAD.decode(signature).ok()?)
            .ok()?;
        Some(sha256(raw.as_bytes()))
    }

    pub(crate) fn session_selector(
        &self,
        current_session_id: &str,
        target_session_id: &str,
    ) -> String {
        let mut mac = self.mac.clone();
        mac.update(b"session-selector\0");
        mac.update(current_session_id.as_bytes());
        mac.update(b"\0");
        mac.update(target_session_id.as_bytes());
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    }

    pub async fn browser(&self, headers: &HeaderMap) -> Result<Option<Browser>, Error> {
        if headers.contains_key(header::AUTHORIZATION) {
            return Err(Error::Forbidden);
        }
        let Some(id) = self.session_id(headers) else {
            return Ok(None);
        };
        let Some(session) = self
            .store
            .session(&id)
            .await?
            .filter(|s| s.expires_at > now())
        else {
            return Ok(None);
        };
        let Some(principal) = self
            .store
            .principal(&session.principal_id)
            .await?
            .filter(|p| {
                p.disabled_at.is_none()
                    && p.issuer == self.config.issuer
                    && p.issuer != WORKLOAD_PRINCIPAL_ISSUER
            })
        else {
            return Ok(None);
        };
        let admin = self.config.admin_subjects.contains(&principal.subject);
        Ok(Some(Browser {
            principal,
            session,
            admin,
        }))
    }

    pub async fn actor(&self, headers: &HeaderMap) -> Result<Actor, Error> {
        let mut headers = headers.get_all(header::AUTHORIZATION).iter();
        let raw = headers
            .next()
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split_once(' '))
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Bearer"))
            .map(|(_, t)| t)
            .filter(|t| !t.is_empty() && t.len() <= 16 * 1024)
            .ok_or(Error::Unauthorized)?;
        if headers.next().is_some() {
            return Err(Error::Unauthorized);
        }
        let (actor, local_use) = if raw.starts_with(&self.config.token_prefix) {
            let (id, candidate) =
                token_claim(&self.config.token_prefix, raw).ok_or(Error::Unauthorized)?;
            let token = self.store.token(id).await?.ok_or(Error::Unauthorized)?;
            let checked_at = now();
            if !token_matches(&token.digest, &candidate)
                || token.revoked_at.is_some()
                || token.expires_at.is_some_and(|t| t <= checked_at)
            {
                return Err(Error::Unauthorized);
            }
            let principal = self.store.principal(&token.principal_id).await?;
            let principal = active(principal)?;
            let local_use = Some((checked_at, token.last_used_at));
            (
                Actor {
                    principal_id: principal.id,
                    token_id: Some(token.id),
                    token_expires_at: None,
                    auth_kind: "workload",
                    scopes: token.scopes,
                    track_scope: token.track_scope,
                    subject_allowlist: token.subject_allowlist,
                },
                local_use,
            )
        } else {
            let claims = self.oidc.access(&self.config, raw).await.map_err(|err| {
                tracing::debug!(error = ?err, "OIDC access token validation failed");
                Error::Unauthorized
            })?;
            // OIDC access validation already requires the upload scope.
            if self.config.issuer == WORKLOAD_PRINCIPAL_ISSUER {
                return Err(Error::Unauthorized);
            }
            let expires_at = i64::try_from(claims.exp).map_err(|_| Error::Unauthorized)?;
            // Read before writing: an established principal must not take a row lock per request.
            let principal = match self
                .store
                .principal_by_subject(&self.config.issuer, &claims.sub)
                .await?
            {
                Some(principal) => principal,
                None => {
                    self.store
                        .provision_principal(
                            &random().map_err(Error::internal)?,
                            &self.config.issuer,
                            &claims.sub,
                        )
                        .await?
                }
            };
            if principal.disabled_at.is_some() {
                return Err(Error::Unauthorized);
            }
            (
                Actor {
                    principal_id: principal.id,
                    token_id: None,
                    token_expires_at: Some(expires_at),
                    auth_kind: "oidc",
                    scopes: claims
                        .scope
                        .as_deref()
                        .unwrap_or("")
                        .split(' ')
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect(),
                    track_scope: None,
                    subject_allowlist: None,
                },
                None,
            )
        };
        if !actor.scopes.contains(&self.config.upload_scope) {
            return Err(Error::Forbidden);
        }
        if let (Some(id), Some((now, last_used))) = (&actor.token_id, local_use)
            && last_used.is_none_or(|ts| ts <= now - TOKEN_TOUCH_INTERVAL)
        {
            match tokio::time::timeout(
                TOKEN_TOUCH_TIMEOUT,
                self.store
                    .touch_token_last_used(id, now, TOKEN_TOUCH_INTERVAL),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(error)) => tracing::warn!(%error, "could not record workload token use"),
                Err(_) => tracing::warn!("timed out recording workload token use"),
            }
        }
        Ok(actor)
    }

    pub async fn mint(
        &self,
        actor: Credential<'_>,
        track_scope: Option<Vec<String>>,
        subject_allowlist: Option<Vec<String>>,
        expires_at: Option<i64>,
    ) -> Result<String, Error> {
        for list in [&track_scope, &subject_allowlist].into_iter().flatten() {
            if list.len() > 256 || list.iter().any(|id| !token_scope_item(id)) {
                return Err(Error::Bad("invalid token scope"));
            }
        }
        let (id, digest, formatted) =
            generate_token(&self.config.token_prefix).map_err(Error::internal)?;
        self.store
            .create_token(
                actor,
                Token {
                    id,
                    principal_id: actor.principal_id.to_owned(),
                    digest,
                    scopes: vec![self.config.upload_scope.clone()],
                    track_scope,
                    subject_allowlist,
                    expires_at,
                    revoked_at: None,
                    last_used_at: None,
                    managed_name: None,
                    managed_output_path: None,
                    managed_cleaned_at: None,
                    managed_reader_gid: None,
                },
            )
            .await
            .map_err(|e| {
                if matches!(e, StoreError::NotFound) {
                    Error::Unauthorized
                } else {
                    e.into()
                }
            })?;
        Ok(formatted)
    }
}

fn active(principal: Option<Principal>) -> Result<Principal, Error> {
    principal
        .filter(|p| p.disabled_at.is_none())
        .ok_or(Error::Unauthorized)
}
