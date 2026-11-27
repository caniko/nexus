use super::{SavedToken, token_string};
use anyhow::{Result, bail, ensure};
use serde::Deserialize;
use std::time::Duration;
use tokio::time::{Instant, sleep_until};

#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    device_authorization_endpoint: String,
    token_endpoint: String,
}
#[derive(Deserialize)]
struct Code {
    device_code: String,
    user_code: String,
    verification_uri: String,
    expires_in: u64,
    interval: Option<u64>,
}
#[derive(Deserialize)]
struct Token {
    access_token: String,
    token_type: String,
    expires_in: u64,
}

pub(super) async fn bounded(mut response: reqwest::Response) -> Result<Vec<u8>> {
    let mut raw = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            raw.len() + chunk.len() <= 1024 * 1024,
            "response body is too large"
        );
        raw.extend_from_slice(&chunk);
    }
    Ok(raw)
}

pub(super) async fn login(
    issuer: &str,
    client: &str,
    scope: &str,
    dev: bool,
) -> Result<SavedToken> {
    let origin = nexus_core::endpoint(issuer, dev)?;
    ensure!(origin.query().is_none(), "issuer cannot contain a query");
    let endpoint = |raw: &str| -> Result<url::Url> {
        let url = nexus_core::endpoint(raw, dev)?;
        ensure!(
            url.origin() == origin.origin(),
            "discovery endpoint crosses issuer origin"
        );
        Ok(url)
    };
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(8))
        .build()?;
    let discovery = http
        .get(format!(
            "{}/.well-known/openid-configuration",
            issuer.trim_end_matches('/')
        ))
        .send()
        .await?;
    let disco: Discovery = serde_json::from_value(nexus_core::parse_json(
        &bounded(discovery.error_for_status()?).await?,
    )?)?;
    ensure!(
        disco.issuer == issuer,
        "discovered issuer does not match exactly"
    );
    let device = endpoint(&disco.device_authorization_endpoint)?;
    let token = endpoint(&disco.token_endpoint)?;
    let response = http
        .post(device)
        .form(&[("client_id", client), ("scope", scope)])
        .send()
        .await?
        .error_for_status()?;
    let code: Code = serde_json::from_value(nexus_core::parse_json(&bounded(response).await?)?)?;
    let verification = endpoint(&code.verification_uri)?;
    ensure!(
        !code.user_code.is_empty()
            && code.user_code.len() <= 64
            && code.user_code.bytes().all(|b| b.is_ascii_graphic()),
        "invalid device user code"
    );
    ensure!(
        !code.device_code.is_empty() && code.expires_in > 0,
        "invalid device authorization"
    );
    eprintln!("Open {verification} and enter code: {}", code.user_code);
    let deadline = Instant::now() + Duration::from_secs(code.expires_in.min(900));
    let mut interval = Duration::from_secs(code.interval.unwrap_or(5).clamp(1, 900));
    loop {
        let next = Instant::now() + interval;
        if next >= deadline {
            bail!("device authorization expired");
        }
        sleep_until(next).await;
        let response = tokio::time::timeout_at(
            deadline,
            http.post(token.clone())
                .form(&[
                    ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                    ("client_id", client),
                    ("device_code", &code.device_code),
                ])
                .send(),
        )
        .await;
        let response = match response {
            Ok(Ok(response)) => response,
            Ok(Err(e)) if e.is_timeout() || e.is_connect() => {
                interval = interval.saturating_mul(2);
                continue;
            }
            _ => bail!("device token request failed or expired"),
        };
        let status = response.status();
        if status.as_u16() == 429 {
            let retry = response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|h| h.to_str().ok())
                .and_then(|h| h.parse::<u64>().ok())
                .unwrap_or(0);
            interval = (interval + Duration::from_secs(5)).max(Duration::from_secs(retry.min(900)));
            continue;
        }
        let raw = tokio::time::timeout_at(deadline, bounded(response)).await??;
        let payload = nexus_core::parse_json(&raw)?;
        if status.is_success() {
            let token: Token = serde_json::from_value(payload)
                .map_err(|_| anyhow::anyhow!("invalid token response"))?;
            ensure!(
                token.token_type.eq_ignore_ascii_case("Bearer")
                    && token.expires_in > 0
                    && token.expires_in <= 86400,
                "issuer did not return a short-lived Bearer access token"
            );
            return Ok(SavedToken {
                access_token: token_string(token.access_token)?,
                expires_at: Some(nexus_core::now() + token.expires_in as i64),
            });
        }
        match payload["error"].as_str() {
            Some("authorization_pending") => {}
            Some("slow_down") => {
                interval += Duration::from_secs(5);
            }
            Some("access_denied") => bail!("device authorization was denied"),
            Some("expired_token") => bail!("device authorization expired"),
            _ => bail!("device token endpoint returned {status}"),
        }
    }
}
