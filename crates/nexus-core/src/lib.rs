pub mod bundle;
pub mod config;
#[cfg(feature = "brick-disclosure")]
pub mod feedback;
pub mod highlights;
pub mod json;

#[cfg(feature = "brick-audit")]
pub use bundle::{AuditBundle, AuditManifest, MetricTable, PhemusBundle};
pub use bundle::{BUNDLE_LIMIT, FILE_LIMIT, Upload};
#[cfg(feature = "brick-dandi")]
pub use bundle::{DandisetMetadata, ReviewBundle};
pub use config::{
    AuditTrackSpec, AuthSettings, ConfigError, NexusConfig, SiteConfig, TelemetrySettings,
    TrackConfig, TrackKind,
};
pub use highlights::*;
pub use json::{canonical_json_bytes, parse_json, sha256};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Invalid(&'static str),
    #[error("document fails {0} schema")]
    Schema(&'static str),
    #[error("content hash or declared length mismatch")]
    Conflict,
    #[error("file or bundle exceeds the size limit")]
    TooLarge,
    #[error("malformed JSON")]
    Json(#[from] serde_json::Error),
}

pub fn endpoint(raw: &str, allow_loopback: bool) -> Result<url::Url, Error> {
    let url = url::Url::parse(raw).map_err(|_| Error::Invalid("invalid endpoint URL"))?;
    let loopback = url.host() == Some(url::Host::Ipv4(std::net::Ipv4Addr::LOCALHOST));
    if (url.scheme() != "https" && !(allow_loopback && loopback && url.scheme() == "http"))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.host().is_none()
    {
        return Err(Error::Invalid(
            "endpoint requires HTTPS (except explicit loopback development)",
        ));
    }
    Ok(url)
}

pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

pub fn epoch(raw: &str) -> Result<i64, Error> {
    let date = chrono::DateTime::parse_from_rfc3339(raw)
        .map_err(|_| Error::Invalid("invalid RFC 3339 timestamp"))?;
    if date.timestamp_subsec_nanos() != 0 {
        return Err(Error::Invalid("timestamp must have whole-second precision"));
    }
    Ok(date.timestamp())
}
