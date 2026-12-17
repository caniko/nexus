use super::{Credential, Result, StoreError};
use async_trait::async_trait;
use nexus_core::sha256;
use serde::{Deserialize, Serialize};

pub const MAX_PILOT_DELIVERABLE_BYTES: usize = 16 * 1024 * 1024;
/// Worst-case `application/x-www-form-urlencoded` body size for a deliverable up to
/// `MAX_PILOT_DELIVERABLE_BYTES`: base64 expands by 4/3 and percent-encoding can triple
/// `+`, `/`, and `=` characters (up to 4x raw bytes), plus form field metadata overhead.
pub const MAX_PILOT_DELIVERABLE_FORM_BYTES: usize =
    MAX_PILOT_DELIVERABLE_BYTES.div_ceil(3) * 4 * 3 + 256 * 1024;
pub const MAX_PILOT_TEXT_BYTES: usize = 32 * 1024;
pub const MAX_PILOT_SHORT_BYTES: usize = 256;

pub const PILOT_STATUSES: &[&str] = &[
    "provisioned",
    "active",
    "delivering",
    "completed",
    "archived",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PilotMatchKind {
    Subject,
    Email,
}

impl PilotMatchKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Subject => "subject",
            Self::Email => "email",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "subject" => Ok(Self::Subject),
            "email" => Ok(Self::Email),
            _ => Err(StoreError::Invalid(nexus_core::Error::Invalid(
                "pilot membership match_kind must be 'subject' or 'email'",
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PilotWorkspace {
    pub slug: String,
    pub title: String,
    pub organization: String,
    pub status: String,
    pub onboarding_summary: String,
    pub scope_notes: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PilotMembership {
    pub workspace_slug: String,
    pub match_kind: PilotMatchKind,
    pub match_value: String,
    pub role_label: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PilotDeliverableMeta {
    pub id: String,
    pub workspace_slug: String,
    pub title: String,
    pub summary: String,
    pub filename: String,
    pub content_type: String,
    pub sha256: String,
    pub size_bytes: i64,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PilotDeliverable {
    pub meta: PilotDeliverableMeta,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct PilotWorkspaceInput {
    pub slug: String,
    pub title: String,
    pub organization: String,
    pub status: String,
    pub onboarding_summary: String,
    pub scope_notes: String,
}

#[derive(Debug, Clone)]
pub struct PilotDeliverableInput {
    pub workspace_slug: String,
    pub id: String,
    pub title: String,
    pub summary: String,
    pub filename: String,
    pub content_type: String,
    pub data: Vec<u8>,
}

pub fn valid_pilot_slug(slug: &str) -> bool {
    (1..=63).contains(&slug.len())
        && slug.bytes().enumerate().all(|(index, b)| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || (index > 0 && b == b'-')
        })
}

pub fn valid_deliverable_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id.bytes().enumerate().all(|(index, b)| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || (index > 0 && b"._-".contains(&b))
        })
}

pub fn valid_pilot_status(status: &str) -> bool {
    PILOT_STATUSES.contains(&status)
}

pub fn normalize_verified_email(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if !(3..=320).contains(&trimmed.len())
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return None;
    }
    let (local, domain) = trimmed.split_once('@')?;
    if local.is_empty() || domain.is_empty() || domain.contains('@') || !domain.contains('.') {
        return None;
    }
    Some(trimmed)
}

pub fn normalize_match_value(kind: PilotMatchKind, raw: &str) -> Result<String> {
    match kind {
        PilotMatchKind::Subject => {
            let value = raw.trim();
            if value.is_empty() || value.len() > 512 || value.bytes().any(|b| b.is_ascii_control())
            {
                return Err(StoreError::Invalid(nexus_core::Error::Invalid(
                    "invalid OIDC subject identifier",
                )));
            }
            Ok(value.to_owned())
        }
        PilotMatchKind::Email => normalize_verified_email(raw).ok_or_else(|| {
            StoreError::Invalid(nexus_core::Error::Invalid("invalid pilot email address"))
        }),
    }
}

pub fn safe_deliverable_filename(raw: &str) -> Option<String> {
    let name = raw.trim();
    if name.is_empty()
        || name.len() > 128
        || name == "."
        || name == ".."
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
    {
        return None;
    }
    Some(name.to_owned())
}

pub fn safe_deliverable_content_type(raw: &str, filename: &str) -> &'static str {
    let base = raw
        .split(';')
        .next()
        .map(str::trim)
        .unwrap_or("")
        .to_ascii_lowercase();
    match base.as_str() {
        "text/markdown" => "text/markdown; charset=utf-8",
        "text/csv" => "text/csv; charset=utf-8",
        "text/plain" => "text/plain; charset=utf-8",
        "application/json" => "application/json",
        "application/pdf" => "application/pdf",
        "application/zip" => "application/zip",
        "application/gzip" => "application/gzip",
        "application/octet-stream" => "application/octet-stream",
        "" => infer_content_type(filename),
        _ => "application/octet-stream",
    }
}

fn infer_content_type(filename: &str) -> &'static str {
    let ext = filename
        .rsplit_once('.')
        .map(|(_, ext)| ext.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "md" | "markdown" => "text/markdown; charset=utf-8",
        "csv" => "text/csv; charset=utf-8",
        "txt" | "tsv" | "log" => "text/plain; charset=utf-8",
        "json" => "application/json",
        "pdf" => "application/pdf",
        "zip" => "application/zip",
        "gz" | "tgz" => "application/gzip",
        _ => "application/octet-stream",
    }
}

fn validate_short_text(value: &str, msg: &'static str) -> Result<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_PILOT_SHORT_BYTES || trimmed.contains('\0') {
        return Err(StoreError::Invalid(nexus_core::Error::Invalid(msg)));
    }
    Ok(trimmed.to_owned())
}

fn validate_long_text(value: &str, msg: &'static str) -> Result<String> {
    let trimmed = value.trim();
    if trimmed.len() > MAX_PILOT_TEXT_BYTES || trimmed.contains('\0') {
        return Err(StoreError::Invalid(nexus_core::Error::Invalid(msg)));
    }
    Ok(trimmed.to_owned())
}

impl PilotWorkspaceInput {
    pub fn validate(self) -> Result<Self> {
        if !valid_pilot_slug(&self.slug) {
            return Err(StoreError::Invalid(nexus_core::Error::Invalid(
                "pilot workspace slug must be a lowercase URL slug of 1–63 characters",
            )));
        }
        if !valid_pilot_status(&self.status) {
            return Err(StoreError::Invalid(nexus_core::Error::Invalid(
                "pilot workspace status must be provisioned, active, delivering, completed, or archived",
            )));
        }
        Ok(Self {
            slug: self.slug,
            title: validate_short_text(&self.title, "pilot workspace title is invalid")?,
            organization: validate_short_text(
                &self.organization,
                "pilot workspace organization is invalid",
            )?,
            status: self.status,
            onboarding_summary: validate_long_text(
                &self.onboarding_summary,
                "pilot onboarding summary is invalid",
            )?,
            scope_notes: validate_long_text(&self.scope_notes, "pilot scope notes are invalid")?,
        })
    }
}

impl PilotDeliverableInput {
    pub fn validate(self) -> Result<(PilotDeliverableMeta, Vec<u8>)> {
        if !valid_pilot_slug(&self.workspace_slug) {
            return Err(StoreError::Invalid(nexus_core::Error::Invalid(
                "invalid pilot workspace slug",
            )));
        }
        if !valid_deliverable_id(&self.id) {
            return Err(StoreError::Invalid(nexus_core::Error::Invalid(
                "deliverable ID must be 1–128 lowercase ASCII letters, digits, '.', '_' or '-'",
            )));
        }
        if self.data.len() > MAX_PILOT_DELIVERABLE_BYTES {
            return Err(StoreError::Invalid(nexus_core::Error::TooLarge));
        }
        let title = validate_short_text(&self.title, "deliverable title is invalid")?;
        let summary = validate_long_text(&self.summary, "deliverable summary is invalid")?;
        let filename = safe_deliverable_filename(&self.filename).ok_or_else(|| {
            StoreError::Invalid(nexus_core::Error::Invalid(
                "deliverable filename must be a safe ASCII filename without path separators",
            ))
        })?;
        let content_type = safe_deliverable_content_type(&self.content_type, &filename).to_owned();
        let digest = sha256(&self.data);
        let size_bytes = i64::try_from(self.data.len())
            .map_err(|_| StoreError::Invalid(nexus_core::Error::TooLarge))?;
        Ok((
            PilotDeliverableMeta {
                id: self.id,
                workspace_slug: self.workspace_slug,
                title,
                summary,
                filename,
                content_type,
                sha256: digest,
                size_bytes,
                created_at: 0,
            },
            self.data,
        ))
    }
}

pub fn validate_role_label(raw: &str) -> Result<String> {
    let value = if raw.trim().is_empty() {
        "pilot"
    } else {
        raw.trim()
    };
    validate_short_text(value, "pilot role label is invalid")
}

#[async_trait]
pub trait PilotStore: Send + Sync {
    async fn workspaces_for_principal(
        &self,
        subject: &str,
        verified_email: Option<&str>,
    ) -> Result<Vec<PilotWorkspace>>;

    async fn workspace_for_principal(
        &self,
        slug: &str,
        subject: &str,
        verified_email: Option<&str>,
    ) -> Result<Option<PilotWorkspace>>;

    async fn list_all_workspaces(&self) -> Result<Vec<PilotWorkspace>>;

    async fn workspace(&self, slug: &str) -> Result<Option<PilotWorkspace>>;

    async fn upsert_workspace(
        &self,
        actor: Option<Credential<'_>>,
        input: PilotWorkspaceInput,
        now: i64,
    ) -> Result<PilotWorkspace>;

    async fn list_memberships(&self, workspace_slug: &str) -> Result<Vec<PilotMembership>>;

    async fn bind_member(
        &self,
        actor: Option<Credential<'_>>,
        workspace_slug: &str,
        match_kind: PilotMatchKind,
        match_value: &str,
        role_label: &str,
        now: i64,
    ) -> Result<PilotMembership>;

    async fn unbind_member(
        &self,
        actor: Option<Credential<'_>>,
        workspace_slug: &str,
        match_kind: PilotMatchKind,
        match_value: &str,
    ) -> Result<bool>;

    async fn list_deliverables_for_principal(
        &self,
        workspace_slug: &str,
        subject: &str,
        verified_email: Option<&str>,
    ) -> Result<Option<Vec<PilotDeliverableMeta>>>;

    async fn deliverable_for_principal(
        &self,
        workspace_slug: &str,
        deliverable_id: &str,
        subject: &str,
        verified_email: Option<&str>,
    ) -> Result<Option<PilotDeliverable>>;

    async fn list_deliverables(&self, workspace_slug: &str) -> Result<Vec<PilotDeliverableMeta>>;

    async fn deliverable(
        &self,
        workspace_slug: &str,
        deliverable_id: &str,
    ) -> Result<Option<PilotDeliverable>>;

    async fn put_deliverable(
        &self,
        actor: Option<Credential<'_>>,
        input: PilotDeliverableInput,
        now: i64,
    ) -> Result<PilotDeliverableMeta>;

    async fn delete_deliverable(
        &self,
        actor: Option<Credential<'_>>,
        workspace_slug: &str,
        deliverable_id: &str,
    ) -> Result<bool>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slug_and_identifier_validation() {
        assert!(valid_pilot_slug("acme-bio-2026"));
        assert!(valid_pilot_slug("p1"));
        assert!(!valid_pilot_slug(""));
        assert!(!valid_pilot_slug("-acme"));
        assert!(!valid_pilot_slug("Acme"));
        assert!(!valid_pilot_slug("acme/pilot"));

        assert!(valid_deliverable_id("w8-report.md"));
        assert!(valid_deliverable_id("bundle_01"));
        assert!(!valid_deliverable_id(""));
        assert!(!valid_deliverable_id("../secret"));
        assert!(!valid_deliverable_id(".hidden"));
        assert!(!valid_deliverable_id("Report.MD"));
    }

    #[test]
    fn verified_email_and_filename_safety() {
        assert_eq!(
            normalize_verified_email("  Pilot@Example.COM "),
            Some("pilot@example.com".into())
        );
        assert_eq!(normalize_verified_email("not-an-email"), None);
        assert_eq!(normalize_verified_email("a@b"), None);
        assert_eq!(normalize_verified_email("a b@example.com"), None);

        assert_eq!(
            safe_deliverable_filename("pilot-report.pdf"),
            Some("pilot-report.pdf".into())
        );
        assert_eq!(safe_deliverable_filename("../etc/passwd"), None);
        assert_eq!(safe_deliverable_filename("a/b.txt"), None);
        assert_eq!(safe_deliverable_filename(".."), None);

        // HTML and SVG must downgrade to octet-stream so downloads never render active scripts.
        assert_eq!(
            safe_deliverable_content_type("text/html", "report.html"),
            "application/octet-stream"
        );
        assert_eq!(
            safe_deliverable_content_type("image/svg+xml", "chart.svg"),
            "application/octet-stream"
        );
        assert_eq!(
            safe_deliverable_content_type("", "metrics.csv"),
            "text/csv; charset=utf-8"
        );
    }
}
