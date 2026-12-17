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
    pub ship_targets: Vec<ShipTarget>,
    pub accepted_peers: Vec<AcceptedPeer>,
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
        let web_scopes: Vec<_> = self.auth.web_scopes.split_whitespace().collect();
        if [
            &self.auth.web_client_id,
            &self.auth.upload_client_id,
            &self.auth.upload_scope,
            &self.auth.reviewer_group,
            &self.auth.pilot_group,
            &self.auth.pilot_base_group,
        ]
        .into_iter()
        .any(|value| value.trim().is_empty())
            || !web_scopes.contains(&"openid")
            || !web_scopes
                .iter()
                .all(|scope| scope.bytes().all(|b| b.is_ascii_graphic()))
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
            if !valid_track_id(&track.id) || !ids.insert(track.id.as_str()) {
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
            if track.kind == TrackKind::LiveFeed && track.disclosure {
                return Err(ConfigError::Invalid(
                    "live-feed tracks do not support disclosure",
                ));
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
        let tracks_ok = |tracks: &[String]| {
            let mut seen = HashSet::new();
            !tracks.is_empty()
                && tracks.iter().all(|id| {
                    valid_track_id(id)
                        && seen.insert(id)
                        && (self.tracks.is_empty()
                            || self.tracks.iter().any(|t| t.enabled && t.id == *id))
                })
        };
        let mut targets = HashSet::new();
        for target in &self.ship_targets {
            let url = endpoint(&target.remote_url, true)
                .map_err(|_| ConfigError::Invalid("invalid ship target remote_url"))?;
            if !valid_key(&target.id)
                || !targets.insert(&target.id)
                || url.query().is_some()
                || url.origin() == origin.origin()
                || target.token_file.as_os_str().is_empty()
                || !tracks_ok(&target.tracks)
                || target
                    .target_track
                    .as_deref()
                    .is_some_and(|id| !valid_track_id(id))
                || target.target_track.is_some() && target.target_track_prefix.is_some()
                || target
                    .tracks
                    .iter()
                    .any(|id| !valid_track_id(&target.remote_track(id)))
                || !(1..=256).contains(&target.max_batch_size)
                || !(1..=86_400).contains(&target.poll_interval_secs)
                || !(target.include_live_values || target.include_developments)
            {
                return Err(ConfigError::Invalid("invalid ship target settings"));
            }
        }
        let peer_tracks_ok = |tracks: &[String]| {
            let mut seen = HashSet::new();
            !tracks.is_empty()
                && tracks.iter().all(|id| {
                    valid_track_id(id)
                        && seen.insert(id)
                        && self
                            .tracks
                            .iter()
                            .any(|t| t.enabled && t.kind == TrackKind::LiveFeed && t.id == *id)
                })
        };
        let mut peers = HashSet::new();
        let mut origins = HashSet::new();
        for peer in &self.accepted_peers {
            let peer_origin = endpoint(&peer.origin, true)
                .map_err(|_| ConfigError::Invalid("invalid accepted peer origin"))?;
            if !valid_key(&peer.id)
                || !peers.insert(&peer.id)
                || !origins.insert(peer_origin.origin().ascii_serialization())
                || peer_origin.origin() == origin.origin()
                || peer_origin.path() != "/"
                || peer_origin.query().is_some()
                || !peer_tracks_ok(&peer.allowed_tracks)
                || peer.max_hops > i32::MAX as u32
            {
                return Err(ConfigError::Invalid("invalid accepted peer settings"));
            }
        }
        Ok(())
    }
}

pub fn valid_key(key: &str) -> bool {
    (1..=128).contains(&key.len())
        && key
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}

fn valid_track_id(id: &str) -> bool {
    (1..=63).contains(&id.len())
        && id
            .bytes()
            .enumerate()
            .all(|(i, b)| b.is_ascii_lowercase() || b.is_ascii_digit() || (i > 0 && b == b'-'))
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShipTarget {
    pub id: String,
    pub remote_url: String,
    pub token_file: std::path::PathBuf,
    pub tracks: Vec<String>,
    pub target_track: Option<String>,
    pub target_track_prefix: Option<String>,
    #[serde(default = "enabled")]
    pub include_live_values: bool,
    #[serde(default = "enabled")]
    pub include_developments: bool,
    #[serde(default = "poll_interval")]
    pub poll_interval_secs: u64,
    #[serde(default = "batch_size")]
    pub max_batch_size: usize,
}

impl ShipTarget {
    pub fn remote_track(&self, local: &str) -> String {
        self.target_track.clone().unwrap_or_else(|| {
            format!(
                "{}{local}",
                self.target_track_prefix.as_deref().unwrap_or("")
            )
        })
    }
}

fn poll_interval() -> u64 {
    30
}
fn batch_size() -> usize {
    50
}
fn one_hop() -> u32 {
    1
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptedPeer {
    pub id: String,
    pub origin: String,
    pub allowed_tracks: Vec<String>,
    #[serde(default = "one_hop")]
    pub max_hops: u32,
    #[serde(default)]
    pub allow_private: bool,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrackKind {
    Dandi,
    SubjectReview,
    Audit,
    LiveFeed,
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
    pub web_scopes: String,
    pub upload_client_id: String,
    pub upload_scope: String,
    pub reviewer_group: String,
    pub pilot_group: String,
    pub pilot_base_group: String,
    pub admin_subjects: Vec<String>,
}

impl Default for AuthSettings {
    fn default() -> Self {
        Self {
            oidc_issuer: None,
            web_client_id: "nexus-web".into(),
            web_scopes: "openid groups".into(),
            upload_client_id: "nexus-upload".into(),
            upload_scope: "reviews:write".into(),
            reviewer_group: "nexus-reviewers".into(),
            pilot_group: "phemus-pilot".into(),
            pilot_base_group: "phemus-users".into(),
            admin_subjects: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TelemetrySettings {
    pub otlp_endpoint: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    const FEDERATION: &str = r#"
        [site]
        public_origin = "https://nexus.example"

        [[tracks]]
        id = "live"
        kind = "live-feed"
        title = "Live data"
        short_title = "Live"
        description = "Public live data"

        [[ship_targets]]
        id = "outbound"
        remote_url = "https://remote.example/nexus"
        token_file = "/run/credentials/remote"
        tracks = ["live"]
        target_track_prefix = "source-"

        [[accepted_peers]]
        id = "peer"
        origin = "https://peer.example"
        allowed_tracks = ["live"]
    "#;

    #[test]
    fn federation_defaults_and_track_prefix() {
        let config = NexusConfig::from_toml_str(FEDERATION).unwrap();
        assert_eq!(config.tracks[0].kind, TrackKind::LiveFeed);
        assert_eq!(
            serde_json::to_string(&config.tracks[0].kind).unwrap(),
            "\"live-feed\""
        );
        let target = &config.ship_targets[0];
        assert!(target.include_live_values && target.include_developments);
        assert_eq!((target.poll_interval_secs, target.max_batch_size), (30, 50));
        assert_eq!(target.remote_track("live"), "source-live");
        let peer = &config.accepted_peers[0];
        assert_eq!(peer.max_hops, 1);
        assert!(!peer.allow_private);
    }

    #[test]
    fn invalid_federation_config_and_key_slugs() {
        for invalid in [
            format!("{FEDERATION}\nunknown = true"),
            FEDERATION.replace(
                "target_track_prefix = \"source-\"",
                "target_track_prefix = \"source/\"",
            ),
            FEDERATION.replace("tracks = [\"live\"]", "tracks = [\"typo\"]"),
            FEDERATION.replace("https://peer.example", "https://peer.example/path"),
            FEDERATION.replace("https://peer.example", "https://nexus.example:443/"),
            FEDERATION.replace("https://remote.example", "http://remote.example"),
            FEDERATION.replace("kind = \"live-feed\"", "kind = \"audit\""),
        ] {
            assert!(NexusConfig::from_toml_str(&invalid).is_err(), "{invalid}");
        }
        assert!(valid_key("audit.moat_metrics.csv"));
        assert!(valid_key(&"a".repeat(128)));
        for invalid in ["", "a/s", "A", "bad key", "é", &"a".repeat(129)] {
            assert!(!valid_key(invalid), "{invalid}");
        }
    }
}
