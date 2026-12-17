pub(crate) mod admin;
mod highlights;
mod impact;
mod live;
mod memory;
mod pg;
pub mod pilots;
mod projection;

pub use admin::{AdminEntryQuery, AdminPage, AdminTokenQuery};
pub use live::{LiveStore, LiveWrite};
pub use memory::MemoryStore;
pub use pg::PgStore;
pub use pilots::{
    PilotDeliverable, PilotDeliverableInput, PilotDeliverableMeta, PilotMatchKind, PilotMembership,
    PilotStore, PilotWorkspace, PilotWorkspaceInput,
};

pub const WORKLOAD_PRINCIPAL_ISSUER: &str = "urn:nexus:workload";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HighlightsInvalidation {
    Refresh,
    Disconnected,
}

use async_trait::async_trait;
#[cfg(feature = "brick-audit")]
use nexus_core::AuditBundle;
#[cfg(feature = "brick-dandi")]
use nexus_core::DandisetMetadata;
#[cfg(feature = "brick-subject-review")]
use nexus_core::ReviewBundle;
#[cfg(feature = "brick-disclosure")]
use nexus_core::feedback::{FeedbackRecord, Timers};
use nexus_core::{
    HighlightsSnapshot, TrackConfig, TrackKind,
    json::{MAX_MANIFEST_BYTES, canonical_json_bytes_limit},
    sha256,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;

fn items(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or(&[])
}

pub type Result<T> = std::result::Result<T, StoreError>;

pub type ResultRow = Vec<Option<String>>;

pub const RESULT_COLUMNS: &[&str] = &[
    "review_id",
    "dandiset_id",
    "version",
    "dandiset_name",
    "created_at",
    "mode",
    "asset_id",
    "path",
    "size_bytes",
    "encoding",
    "open_status",
    "pin_verification",
    "evidence_level",
    "sample_rate_hz",
    "analysis_sample_rate_hz",
    "duration_s",
    "n_channels",
    "units_before",
    "good_before",
    "mua_before",
    "noise_before",
    "unlabeled_before",
    "units_after",
    "good_after",
    "mua_after",
    "noise_after",
    "n_merges",
    "n_splits",
    "n_removed",
    "n_relabelled",
    "n_rp_contaminated",
    "n_good_rp_contaminated",
    "n_rp_screened",
    "n_good_rp_screened",
    "n_isi_rate_flagged",
    "n_low_presence",
    "n_unstable",
    "n_amp_cutoff",
    "n_noise_as_good",
    "median_quality_before",
    "median_quality_after",
    "nwbi_critical",
    "nwbi_violation",
    "nwbi_suggestion",
    "n_findings",
    "n_verified_findings",
];

#[test]
fn result_columns_match_migration() {
    let columns: Vec<_> = include_str!("../../../migrations/0001_init.sql")
        .split_once("CREATE VIEW v_result_table (")
        .expect("result view signature")
        .1
        .split_once(") AS")
        .expect("end of result view signature")
        .0
        .split(',')
        .map(str::trim)
        .collect();
    assert_eq!(columns.first(), Some(&"track_id"));
    assert_eq!(&columns[1..], RESULT_COLUMNS);
}

fn snapshot_name(doc: &Value) -> Option<String> {
    doc["name"]
        .as_str()
        .map(|name| name.replace('\0', "\u{fffd}"))
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("not found")]
    NotFound,
    #[error("state conflict")]
    Conflict,
    #[error("credential no longer authorized")]
    Unauthorized,
    #[error("operation not permitted")]
    Forbidden,
    #[error(transparent)]
    Invalid(nexus_core::Error),
    #[error(transparent)]
    Backend(anyhow::Error),
    #[error("commit outcome is unknown")]
    Indeterminate(#[source] anyhow::Error),
}

impl From<sqlx::Error> for StoreError {
    fn from(value: sqlx::Error) -> Self {
        if value
            .as_database_error()
            .is_some_and(|e| e.is_unique_violation())
        {
            return Self::Conflict;
        }
        Self::Backend(value.into())
    }
}

impl From<nexus_core::Error> for StoreError {
    fn from(value: nexus_core::Error) -> Self {
        Self::Invalid(value)
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Principal {
    pub id: String,
    pub issuer: String,
    pub subject: String,
    pub disabled_at: Option<i64>,
}

#[derive(Clone, Copy)]
pub struct Credential<'a> {
    pub principal_id: &'a str,
    pub token_id: Option<&'a str>,
    pub session_id: Option<&'a str>,
    pub token_expires_at: Option<i64>,
}

impl<'a> Credential<'a> {
    pub fn principal(principal_id: &'a str) -> Self {
        Self {
            principal_id,
            token_id: None,
            session_id: None,
            token_expires_at: None,
        }
    }

    fn check_expiry(self) -> Result<()> {
        if self
            .token_expires_at
            .is_some_and(|at| nexus_core::now() > at)
        {
            return Err(StoreError::Unauthorized);
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct PublicationApproval<'a> {
    pub dandiset_meta_sha256: Option<&'a str>,
    pub hold_override: Option<&'a str>, // administrator's reason
    pub live_origin: Option<&'a str>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Session {
    pub id: String,
    pub principal_id: String,
    pub csrf: String,
    pub reviewer: bool,
    pub pilot: bool,
    pub phemus_user: bool,
    pub verified_email: Option<String>,
    pub expires_at: i64,
}

#[derive(sqlx::FromRow)]
pub struct SessionInfo {
    pub id: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Token {
    pub id: String,
    pub principal_id: String,
    pub digest: String,
    pub scopes: Vec<String>,
    pub track_scope: Option<Vec<String>>,
    pub subject_allowlist: Option<Vec<String>>,
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub last_used_at: Option<i64>,
    pub managed_name: Option<String>,
    pub managed_output_path: Option<String>,
    pub managed_cleaned_at: Option<i64>,
    pub managed_reader_gid: Option<i64>,
}

impl Token {
    pub(crate) fn is_managed(&self) -> bool {
        self.managed_name.is_some() && self.managed_output_path.is_some()
    }
}

pub(crate) fn permits(list: Option<&[String]>, value: Option<&str>) -> bool {
    list.is_none_or(|list| value.is_some_and(|value| list.iter().any(|item| item == value)))
}

impl Token {
    fn check_scope(&self, track_id: &str, subject: Option<&str>) -> Result<()> {
        if !permits(self.track_scope.as_deref(), Some(track_id))
            || !permits(self.subject_allowlist.as_deref(), subject)
        {
            return Err(StoreError::Forbidden);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    pub track_id: String,
    pub id: String,
    pub owner: String,
    pub dandiset_id: Option<String>,
    pub state: String,
    pub published_at: Option<i64>,
    pub document: Value,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Blob {
    pub path: String,
    pub kind: String,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Accept,
    Reject,
    Publish,
    Unpublish,
}

#[cfg(any(feature = "brick-subject-review", feature = "brick-audit"))]
pub enum Package {
    #[cfg(feature = "brick-subject-review")]
    Review(ReviewBundle),
    #[cfg(feature = "brick-audit")]
    Audit(AuditBundle),
}

#[cfg(any(feature = "brick-subject-review", feature = "brick-audit"))]
impl Package {
    #[cfg(feature = "brick-subject-review")]
    fn review(&self) -> Option<&ReviewBundle> {
        match self {
            Self::Review(review) => Some(review),
            #[cfg(feature = "brick-audit")]
            Self::Audit(_) => None,
        }
    }

    fn canonical_json(&self) -> &str {
        match self {
            #[cfg(feature = "brick-subject-review")]
            Self::Review(r) => r.canonical_json(),
            #[cfg(feature = "brick-audit")]
            Self::Audit(p) => p.canonical_json(),
        }
    }

    fn parts(
        &self,
        kind: TrackKind,
    ) -> Result<(&str, &nexus_core::Upload, &[nexus_core::bundle::Artifact])> {
        match self {
            #[cfg(feature = "brick-subject-review")]
            Self::Review(r) if matches!(kind, TrackKind::Dandi | TrackKind::SubjectReview) => {
                Ok((&r.id, &r.upload, &r.review.files))
            }
            #[cfg(feature = "brick-audit")]
            Self::Audit(p) if kind == TrackKind::Audit => Ok((&p.id, &p.upload, &p.manifest.files)),
            _ => Err(StoreError::Conflict),
        }
    }

    fn subject(&self) -> Option<&str> {
        match self {
            #[cfg(feature = "brick-subject-review")]
            Self::Review(r) => Some(&r.review.dandiset.id),
            #[cfg(feature = "brick-audit")]
            Self::Audit(_) => None,
        }
    }
}

fn canonical_text(doc: &Value) -> Result<String> {
    Ok(
        String::from_utf8(canonical_json_bytes_limit(doc, MAX_MANIFEST_BYTES)?)
            .expect("canonical JSON is UTF-8"),
    )
}

#[cfg(any(feature = "brick-subject-review", feature = "brick-audit"))]
fn replay(old: &str, new: &str) -> Result<bool> {
    if old == new {
        Ok(false)
    } else {
        Err(StoreError::Conflict)
    }
}

fn approve_snapshot(metadata: Option<String>, expected: Option<&str>) -> Result<Option<String>> {
    if metadata
        .as_ref()
        .map(|doc| sha256(doc.as_bytes()))
        .as_deref()
        != expected
    {
        return Err(StoreError::Conflict);
    }
    Ok(metadata)
}

#[cfg(feature = "brick-disclosure")]
pub(crate) fn active_hold(status: Option<&str>, timers: Timers, now: i64) -> bool {
    status == Some("drafted")
        || (matches!(
            status,
            Some("sent" | "reminded" | "acknowledged" | "accepted")
        ) && timers
            .extension
            .max(timers.eligible)
            .is_some_and(|until| now < until))
}

fn override_hold<'a>(approval: &PublicationApproval<'a>) -> Option<&'a str> {
    approval
        .hold_override
        .filter(|reason| !reason.trim().is_empty())
}

fn transition(
    entry: &Entry,
    kind: TrackKind,
    action: Action,
    now: i64,
    disclosure_open: bool,
) -> Result<(&'static str, Option<i64>)> {
    Ok(match (kind == TrackKind::Audit, action) {
        (false, Action::Accept) if entry.published_at.is_none() => ("accepted", None),
        (false, Action::Reject) if entry.published_at.is_none() => ("rejected", None),
        (false, Action::Publish) if entry.state == "accepted" && !disclosure_open => {
            ("accepted", Some(entry.published_at.unwrap_or(now)))
        }
        (false, Action::Unpublish) if entry.state == "accepted" => ("accepted", None),
        (true, Action::Publish) => ("pending", Some(entry.published_at.unwrap_or(now))),
        (true, Action::Unpublish) => ("pending", None),
        _ => return Err(StoreError::Conflict),
    })
}

/// Database operations on the session holding the reconciliation lock.
#[async_trait]
pub trait TokenReconcileSession: Send {
    async fn principal_by_subject(
        &mut self,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<Principal>>;
    async fn provision_principal(
        &mut self,
        id: &str,
        issuer: &str,
        subject: &str,
    ) -> Result<Principal>;
    async fn token(&mut self, id: &str) -> Result<Option<Token>>;
    async fn pending_managed_tokens(&mut self) -> Result<Vec<Token>>;
    async fn create_managed_token(&mut self, token: Token) -> Result<()>;
    async fn record_managed_reader_gid(
        &mut self,
        id: &str,
        managed_name: &str,
        gid: i64,
    ) -> Result<()>;
    async fn revoke_managed_token(
        &mut self,
        id: &str,
        managed_name: &str,
        now: i64,
        cleaned: bool,
    ) -> Result<()>;
    async fn mark_managed_token_cleaned(
        &mut self,
        id: &str,
        managed_name: &str,
        now: i64,
    ) -> Result<()>;
}

#[async_trait]
pub trait NexusStore: Send + Sync {
    fn live(&self) -> Option<&dyn LiveStore> {
        None
    }
    fn pilots(&self) -> Option<&dyn PilotStore> {
        None
    }

    async fn ready(&self) -> Result<()>;
    async fn principal_by_subject(&self, issuer: &str, subject: &str) -> Result<Option<Principal>>;
    async fn principal(&self, id: &str) -> Result<Option<Principal>>;
    async fn provision_principal(&self, id: &str, issuer: &str, subject: &str)
    -> Result<Principal>;
    async fn disable(&self, actor: Credential<'_>, id: &str, now: i64) -> Result<()>;
    async fn enable_principal(&self, actor: Credential<'_>, id: &str) -> Result<()>;
    async fn list_principals(&self) -> Result<Vec<Principal>>;
    async fn admin_principal_page(
        &self,
        q: &str,
        page: u32,
        page_size: usize,
    ) -> Result<AdminPage<Principal>>;
    async fn create_session(&self, value: Session, now: i64) -> Result<()>;
    async fn session(&self, id: &str) -> Result<Option<Session>>;
    async fn delete_session(&self, id: &str) -> Result<()>;
    async fn list_sessions(&self, principal_id: &str, now: i64) -> Result<Vec<SessionInfo>>;
    async fn delete_other_session(
        &self,
        principal_id: &str,
        current_session_id: &str,
        target_session_id: &str,
        now: i64,
    ) -> Result<bool>;
    async fn delete_other_sessions(
        &self,
        principal_id: &str,
        current_session_id: &str,
    ) -> Result<u64>;
    async fn create_token(&self, actor: Credential<'_>, token: Token) -> Result<()>;
    async fn token(&self, id: &str) -> Result<Option<Token>>;
    async fn touch_token_last_used(
        &self,
        token_id: &str,
        now: i64,
        min_interval_secs: i64,
    ) -> Result<()>;
    async fn tokens(&self, principal: &str) -> Result<Vec<Token>>;
    async fn all_tokens(&self) -> Result<Vec<Token>>;
    async fn admin_token_page(
        &self,
        query: &AdminTokenQuery<'_>,
    ) -> Result<AdminPage<(Token, Option<String>)>>;
    async fn admin_review_page(&self, query: &AdminEntryQuery<'_>) -> Result<AdminPage<Entry>>;
    async fn admin_audit_page(&self, query: &AdminEntryQuery<'_>) -> Result<AdminPage<Entry>>;
    async fn revoke(&self, actor: Credential<'_>, id: &str, now: i64) -> Result<()> {
        self.revoke_token(actor, id, now, false).await
    }
    async fn revoke_token(
        &self,
        actor: Credential<'_>,
        id: &str,
        now: i64,
        admin: bool,
    ) -> Result<()>;
    async fn begin_token_reconciliation(&self) -> Result<Box<dyn TokenReconcileSession + '_>>;
    #[cfg(any(feature = "brick-subject-review", feature = "brick-audit"))]
    async fn put(
        &self,
        credential: Credential<'_>,
        track: &TrackConfig,
        value: Package,
    ) -> Result<bool>;
    async fn entries(
        &self,
        track: &TrackConfig,
        public_only: bool,
        dandiset: Option<&str>,
    ) -> Result<Vec<Entry>>;
    async fn entry(
        &self,
        track: &TrackConfig,
        id: &str,
        public_only: bool,
    ) -> Result<Option<Entry>>;
    async fn moderate(
        &self,
        actor: Credential<'_>,
        track: &TrackConfig,
        id: &str,
        action: Action,
        now: i64,
        approval: PublicationApproval<'_>,
    ) -> Result<()>;
    async fn metadata(
        &self,
        track: &TrackConfig,
        id: &str,
        public_only: bool,
    ) -> Result<Option<Value>>;
    /// Returns whether the metadata document was created.
    #[cfg(feature = "brick-dandi")]
    async fn put_metadata(
        &self,
        credential: Credential<'_>,
        track: &TrackConfig,
        metadata: DandisetMetadata,
    ) -> Result<bool>;
    async fn artifact(
        &self,
        track: &TrackConfig,
        sha: &str,
        public_only: bool,
    ) -> Result<Option<Blob>>;
    /// Returns whether the feedback record was created.
    #[cfg(feature = "brick-disclosure")]
    async fn put_feedback(
        &self,
        credential: Credential<'_>,
        track: &TrackConfig,
        record: FeedbackRecord,
        timers: Timers,
        doc: Value,
    ) -> Result<bool>;
    async fn feedback(
        &self,
        track: &TrackConfig,
        dandiset: Option<&str>,
        public_only: bool,
    ) -> Result<Vec<Value>>;
    #[cfg(feature = "brick-disclosure")]
    async fn feedback_record(
        &self,
        track: &TrackConfig,
        id: &str,
    ) -> Result<Option<(String, Value)>>;
    async fn public_results(
        &self,
        track: &TrackConfig,
        limit: Option<i64>,
        offset: i64,
    ) -> Result<Vec<ResultRow>>;
    async fn public_tracker(
        &self,
        track: &TrackConfig,
        limit: u32,
        offset: i64,
    ) -> Result<Vec<ResultRow>> {
        self.public_results(track, Some(i64::from(limit.min(101))), offset)
            .await
    }
    async fn public_impact(&self, track: &TrackConfig) -> Result<Value>;
    fn highlights_invalidations(&self) -> tokio::sync::mpsc::Receiver<HighlightsInvalidation>;

    async fn public_highlights(
        &self,
        tracks: &[TrackConfig],
        public_origin: &str,
        timeout: Duration,
    ) -> Result<HighlightsSnapshot>;
}
