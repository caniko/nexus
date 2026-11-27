use std::{collections::HashSet, path::Path};

use serde::Deserialize;

use crate::{bundle::valid_path, endpoint};

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to read Nexus configuration")]
    Read(#[from] std::io::Error),
    #[error("invalid Nexus TOML")]
    Toml(#[from] toml::de::Error),
    #[error("invalid Nexus configuration: {0}")]
    Invalid(&'static str),
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NexusConfig {
    pub site: SiteConfig,
    pub tracks: Vec<TrackConfig>,
    pub auth: AuthSettings,
    pub telemetry: TelemetrySettings,
}

impl NexusConfig {
    pub fn from_toml_str(input: &str) -> Result<Self, ConfigError> {
        let config: Self = toml::from_str(input)?;
        config.validate()?;
        Ok(config)
    }

    pub fn load_from_path(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        Self::from_toml_str(&std::fs::read_to_string(path)?)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        let prefix = &self.site.token_prefix;
        if prefix.is_empty()
            || !prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(ConfigError::Invalid(
                "site.token_prefix must use ASCII letters, digits or underscores",
            ));
        }
        let origin = endpoint(&self.site.public_origin, true)
            .map_err(|_| ConfigError::Invalid("invalid site.public_origin"))?;
        if origin.path() != "/" || origin.query().is_some() {
            return Err(ConfigError::Invalid(
                "site.public_origin must be an origin, not a URL path or query",
            ));
        }
        if let Some(cname) = &self.site.cname
            && (!cname.contains('.')
                || cname.len() > 253
                || !cname.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                }))
        {
            return Err(ConfigError::Invalid("site.cname must be a DNS hostname"));
        }
        for (url, field) in [
            (self.site.org_url.as_deref(), "invalid site.org_url"),
            (self.auth.oidc_issuer.as_deref(), "invalid auth.oidc_issuer"),
            (
                self.telemetry.otlp_endpoint.as_deref(),
                "invalid telemetry.otlp_endpoint",
            ),
        ] {
            if let Some(url) = url {
                endpoint(url, true).map_err(|_| ConfigError::Invalid(field))?;
            }
        }
        if [
            &self.auth.web_client_id,
            &self.auth.upload_client_id,
            &self.auth.upload_scope,
            &self.auth.reviewer_group,
        ]
        .into_iter()
        .any(|value| value.trim().is_empty())
            || self.auth.web_client_id == self.auth.upload_client_id
            || self
                .auth
                .admin_subjects
                .iter()
                .any(|value| value.trim().is_empty())
        {
            return Err(ConfigError::Invalid(
                "auth settings require separate, nonblank client IDs and nonblank scope, group and subjects",
            ));
        }
        let mut ids = HashSet::new();
        for track in &self.tracks {
            if track.id.len() > 63
                || !track.id.bytes().enumerate().all(|(i, b)| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || (i > 0 && b == b'-')
                })
                || track.id.is_empty()
                || !ids.insert(track.id.as_str())
            {
                return Err(ConfigError::Invalid(
                    "track IDs must be unique lowercase URL slugs of 1–63 characters",
                ));
            }
            if [&track.title, &track.short_title, &track.description]
                .into_iter()
                .any(|value| value.trim().is_empty())
            {
                return Err(ConfigError::Invalid(
                    "track title, short title and description must not be blank",
                ));
            }
            if let Some(url) = &track.project_url {
                endpoint(url, true)
                    .map_err(|_| ConfigError::Invalid("invalid track project_url"))?;
            }
            if let Some(spec) = track.audit_spec() {
                spec.validate()?;
            } else if !track.required_files.is_empty()
                || !track.optional_kinds.is_empty()
                || !track.metric_tables.is_empty()
            {
                return Err(ConfigError::Invalid(
                    "audit file settings require an audit track",
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SiteConfig {
    pub title: String,
    pub badge: String,
    pub tagline: String,
    pub org_name: String,
    pub org_url: Option<String>,
    pub footer_note: String,
    pub token_prefix: String,
    pub public_origin: String,
    pub cname: Option<String>,
    pub method_intro: Option<String>,
}

impl Default for SiteConfig {
    fn default() -> Self {
        Self {
            title: "Nexus".into(),
            badge: "Research evidence".into(),
            tagline: "Open evidence for scientific work.".into(),
            org_name: "Research team".into(),
            org_url: None,
            footer_note: "Published with Nexus.".into(),
            token_prefix: "nxs_".into(),
            public_origin: "http://127.0.0.1:8780".into(),
            cname: None,
            method_intro: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrackKind {
    Dandi,
    SubjectReview,
    Audit,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrackConfig {
    pub id: String,
    pub kind: TrackKind,
    pub title: String,
    pub short_title: String,
    pub description: String,
    pub project_url: Option<String>,
    #[serde(default = "enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub disclosure: bool,
    #[serde(default)]
    pub required_files: Vec<String>,
    #[serde(default)]
    pub optional_kinds: Vec<String>,
    #[serde(default)]
    pub metric_tables: Vec<String>,
}

fn enabled() -> bool {
    true
}

impl TrackConfig {
    pub fn audit_spec(&self) -> Option<AuditTrackSpec> {
        (self.kind == TrackKind::Audit).then(|| AuditTrackSpec {
            required_files: self.required_files.clone(),
            optional_kinds: self.optional_kinds.clone(),
            metric_tables: self.metric_tables.clone(),
        })
    }
}

/// `manifest.json` is the canonical envelope, not a self-hashed artifact.
/// `report.md` and every configured metric table are always required.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditTrackSpec {
    pub required_files: Vec<String>,
    pub optional_kinds: Vec<String>,
    pub metric_tables: Vec<String>,
}

impl AuditTrackSpec {
    pub fn validate(&self) -> Result<(), ConfigError> {
        for paths in [&self.required_files, &self.metric_tables] {
            let mut seen = HashSet::new();
            if !paths
                .iter()
                .all(|path| valid_path(path) && !path.contains(':') && seen.insert(path))
            {
                return Err(ConfigError::Invalid(
                    "audit paths must be unique, safe relative file paths",
                ));
            }
        }
        if !self.metric_tables.iter().all(|path| {
            path != "manifest.json" && (path.ends_with(".csv") || path.ends_with(".json"))
        }) {
            return Err(ConfigError::Invalid(
                "audit metric tables must be CSV or JSON artifacts",
            ));
        }
        let mut seen = HashSet::new();
        if !self.optional_kinds.iter().all(|kind| {
            !kind.is_empty()
                && kind
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                && seen.insert(kind)
        }) {
            return Err(ConfigError::Invalid(
                "audit optional kinds must be unique ASCII identifiers",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthSettings {
    pub oidc_issuer: Option<String>,
    pub web_client_id: String,
    pub upload_client_id: String,
    pub upload_scope: String,
    pub reviewer_group: String,
    pub admin_subjects: Vec<String>,
}

impl Default for AuthSettings {
    fn default() -> Self {
        Self {
            oidc_issuer: None,
            web_client_id: "nexus-web".into(),
            upload_client_id: "nexus-upload".into(),
            upload_scope: "reviews:write".into(),
            reviewer_group: "nexus-reviewers".into(),
            admin_subjects: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TelemetrySettings {
    pub otlp_endpoint: Option<String>,
}
