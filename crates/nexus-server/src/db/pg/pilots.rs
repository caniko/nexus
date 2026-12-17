use super::*;
use crate::db::pilots::{
    PilotDeliverable, PilotDeliverableInput, PilotDeliverableMeta, PilotMatchKind, PilotMembership,
    PilotStore, PilotWorkspace, PilotWorkspaceInput, normalize_match_value,
    normalize_verified_email, valid_deliverable_id, valid_pilot_slug, validate_role_label,
};

#[derive(sqlx::FromRow)]
struct WorkspaceRow {
    slug: String,
    title: String,
    organization: String,
    status: String,
    onboarding_summary: String,
    scope_notes: String,
    created_at: i64,
    updated_at: i64,
}

impl From<WorkspaceRow> for PilotWorkspace {
    fn from(row: WorkspaceRow) -> Self {
        Self {
            slug: row.slug,
            title: row.title,
            organization: row.organization,
            status: row.status,
            onboarding_summary: row.onboarding_summary,
            scope_notes: row.scope_notes,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

#[derive(sqlx::FromRow)]
struct MembershipRow {
    workspace_slug: String,
    match_kind: String,
    match_value: String,
    role_label: String,
    created_at: i64,
}

impl TryFrom<MembershipRow> for PilotMembership {
    type Error = StoreError;

    fn try_from(row: MembershipRow) -> Result<Self> {
        Ok(Self {
            workspace_slug: row.workspace_slug,
            match_kind: PilotMatchKind::parse(&row.match_kind)?,
            match_value: row.match_value,
            role_label: row.role_label,
            created_at: row.created_at,
        })
    }
}

#[derive(sqlx::FromRow)]
struct DeliverableMetaRow {
    id: String,
    workspace_slug: String,
    title: String,
    summary: String,
    filename: String,
    content_type: String,
    sha256: String,
    size_bytes: i64,
    created_at: i64,
}

impl From<DeliverableMetaRow> for PilotDeliverableMeta {
    fn from(row: DeliverableMetaRow) -> Self {
        Self {
            id: row.id,
            workspace_slug: row.workspace_slug,
            title: row.title,
            summary: row.summary,
            filename: row.filename,
            content_type: row.content_type,
            sha256: row.sha256,
            size_bytes: row.size_bytes,
            created_at: row.created_at,
        }
    }
}

#[derive(sqlx::FromRow)]
struct DeliverableRow {
    id: String,
    workspace_slug: String,
    title: String,
    summary: String,
    filename: String,
    content_type: String,
    sha256: String,
    size_bytes: i64,
    data: Vec<u8>,
    created_at: i64,
}

impl From<DeliverableRow> for PilotDeliverable {
    fn from(row: DeliverableRow) -> Self {
        Self {
            meta: PilotDeliverableMeta {
                id: row.id,
                workspace_slug: row.workspace_slug,
                title: row.title,
                summary: row.summary,
                filename: row.filename,
                content_type: row.content_type,
                sha256: row.sha256,
                size_bytes: row.size_bytes,
                created_at: row.created_at,
            },
            data: row.data,
        }
    }
}

const WORKSPACE_COLS: &str = "w.slug, w.title, w.organization, w.status, w.onboarding_summary, w.scope_notes, w.created_at, w.updated_at";
const DELIVERABLE_META_COLS: &str = "d.id, d.workspace_slug, d.title, d.summary, d.filename, d.content_type, d.sha256::text, d.size_bytes, d.created_at";
const DELIVERABLE_FULL_COLS: &str = "d.id, d.workspace_slug, d.title, d.summary, d.filename, d.content_type, d.sha256::text, d.size_bytes, d.data, d.created_at";

#[async_trait]
impl PilotStore for PgStore {
    async fn workspaces_for_principal(
        &self,
        subject: &str,
        verified_email: Option<&str>,
    ) -> Result<Vec<PilotWorkspace>> {
        let email = verified_email.and_then(normalize_verified_email);
        if subject.is_empty() && email.is_none() {
            return Ok(Vec::new());
        }
        let rows: Vec<WorkspaceRow> = sqlx::query_as(&format!(
            r#"SELECT {WORKSPACE_COLS}
               FROM pilot_workspaces w
               WHERE EXISTS (
                   SELECT 1 FROM pilot_memberships m
                   WHERE m.workspace_slug = w.slug
                     AND (
                         ($1 <> '' AND m.match_kind = 'subject' AND m.match_value = $1)
                         OR ($2::text IS NOT NULL AND m.match_kind = 'email' AND m.match_value = $2)
                     )
               )
               ORDER BY w.slug COLLATE "C" ASC"#
        ))
        .bind(subject)
        .bind(email)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn workspace_for_principal(
        &self,
        slug: &str,
        subject: &str,
        verified_email: Option<&str>,
    ) -> Result<Option<PilotWorkspace>> {
        if !valid_pilot_slug(slug) {
            return Ok(None);
        }
        let email = verified_email.and_then(normalize_verified_email);
        if subject.is_empty() && email.is_none() {
            return Ok(None);
        }
        let row: Option<WorkspaceRow> = sqlx::query_as(&format!(
            r#"SELECT {WORKSPACE_COLS}
               FROM pilot_workspaces w
               WHERE w.slug = $1
                 AND EXISTS (
                     SELECT 1 FROM pilot_memberships m
                     WHERE m.workspace_slug = w.slug
                       AND (
                           ($2 <> '' AND m.match_kind = 'subject' AND m.match_value = $2)
                           OR ($3::text IS NOT NULL AND m.match_kind = 'email' AND m.match_value = $3)
                       )
                 )"#
        ))
        .bind(slug)
        .bind(subject)
        .bind(email)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(Into::into))
    }

    async fn list_all_workspaces(&self) -> Result<Vec<PilotWorkspace>> {
        let rows: Vec<WorkspaceRow> = sqlx::query_as(&format!(
            r#"SELECT {WORKSPACE_COLS} FROM pilot_workspaces w ORDER BY w.slug COLLATE "C" ASC"#
        ))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn workspace(&self, slug: &str) -> Result<Option<PilotWorkspace>> {
        if !valid_pilot_slug(slug) {
            return Ok(None);
        }
        let row: Option<WorkspaceRow> = sqlx::query_as(&format!(
            "SELECT {WORKSPACE_COLS} FROM pilot_workspaces w WHERE w.slug = $1"
        ))
        .bind(slug)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(Into::into))
    }

    async fn upsert_workspace(
        &self,
        actor: Option<Credential<'_>>,
        input: PilotWorkspaceInput,
        now: i64,
    ) -> Result<PilotWorkspace> {
        let input = input.validate()?;
        let mut tx = self.pool.begin().await?;
        if let Some(actor) = actor {
            check_credential(&mut tx, actor).await?;
        }
        let row: WorkspaceRow = sqlx::query_as(
            "INSERT INTO pilot_workspaces
                (slug, title, organization, status, onboarding_summary, scope_notes, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $7)
             ON CONFLICT (slug) DO UPDATE SET
                title = EXCLUDED.title,
                organization = EXCLUDED.organization,
                status = EXCLUDED.status,
                onboarding_summary = EXCLUDED.onboarding_summary,
                scope_notes = EXCLUDED.scope_notes,
                updated_at = EXCLUDED.updated_at
             RETURNING slug, title, organization, status, onboarding_summary, scope_notes, created_at, updated_at",
        )
        .bind(&input.slug)
        .bind(&input.title)
        .bind(&input.organization)
        .bind(&input.status)
        .bind(&input.onboarding_summary)
        .bind(&input.scope_notes)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(row.into())
    }

    async fn list_memberships(&self, workspace_slug: &str) -> Result<Vec<PilotMembership>> {
        if !valid_pilot_slug(workspace_slug) {
            return Ok(Vec::new());
        }
        let rows: Vec<MembershipRow> = sqlx::query_as(
            r#"SELECT workspace_slug, match_kind, match_value, role_label, created_at
               FROM pilot_memberships
               WHERE workspace_slug = $1
               ORDER BY match_kind COLLATE "C" ASC, match_value COLLATE "C" ASC"#,
        )
        .bind(workspace_slug)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn bind_member(
        &self,
        actor: Option<Credential<'_>>,
        workspace_slug: &str,
        match_kind: PilotMatchKind,
        match_value: &str,
        role_label: &str,
        now: i64,
    ) -> Result<PilotMembership> {
        if !valid_pilot_slug(workspace_slug) {
            return Err(StoreError::NotFound);
        }
        let match_value = normalize_match_value(match_kind, match_value)?;
        let role_label = validate_role_label(role_label)?;
        let mut tx = self.pool.begin().await?;
        if let Some(actor) = actor {
            check_credential(&mut tx, actor).await?;
        }
        let exists: Option<i32> =
            sqlx::query_scalar("SELECT 1 FROM pilot_workspaces WHERE slug = $1 FOR SHARE")
                .bind(workspace_slug)
                .fetch_optional(&mut *tx)
                .await?;
        if exists.is_none() {
            return Err(StoreError::NotFound);
        }
        let row: MembershipRow = sqlx::query_as(
            "INSERT INTO pilot_memberships (workspace_slug, match_kind, match_value, role_label, created_at)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (workspace_slug, match_kind, match_value) DO UPDATE SET
                role_label = EXCLUDED.role_label
             RETURNING workspace_slug, match_kind, match_value, role_label, created_at",
        )
        .bind(workspace_slug)
        .bind(match_kind.as_str())
        .bind(&match_value)
        .bind(&role_label)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        row.try_into()
    }

    async fn unbind_member(
        &self,
        actor: Option<Credential<'_>>,
        workspace_slug: &str,
        match_kind: PilotMatchKind,
        match_value: &str,
    ) -> Result<bool> {
        if !valid_pilot_slug(workspace_slug) {
            return Ok(false);
        }
        let match_value = normalize_match_value(match_kind, match_value)?;
        let mut tx = self.pool.begin().await?;
        if let Some(actor) = actor {
            check_credential(&mut tx, actor).await?;
        }
        let result = sqlx::query(
            "DELETE FROM pilot_memberships
             WHERE workspace_slug = $1 AND match_kind = $2 AND match_value = $3",
        )
        .bind(workspace_slug)
        .bind(match_kind.as_str())
        .bind(&match_value)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(result.rows_affected() != 0)
    }

    async fn list_deliverables_for_principal(
        &self,
        workspace_slug: &str,
        subject: &str,
        verified_email: Option<&str>,
    ) -> Result<Option<Vec<PilotDeliverableMeta>>> {
        if !valid_pilot_slug(workspace_slug) {
            return Ok(None);
        }
        let email = verified_email.and_then(normalize_verified_email);
        if subject.is_empty() && email.is_none() {
            return Ok(None);
        }
        let authorized: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM pilot_workspaces w
             WHERE w.slug = $1
               AND EXISTS (
                   SELECT 1 FROM pilot_memberships m
                   WHERE m.workspace_slug = w.slug
                     AND (
                         ($2 <> '' AND m.match_kind = 'subject' AND m.match_value = $2)
                         OR ($3::text IS NOT NULL AND m.match_kind = 'email' AND m.match_value = $3)
                     )
               )",
        )
        .bind(workspace_slug)
        .bind(subject)
        .bind(&email)
        .fetch_optional(&self.pool)
        .await?;
        if authorized.is_none() {
            return Ok(None);
        }
        let rows: Vec<DeliverableMetaRow> = sqlx::query_as(&format!(
            r#"SELECT {DELIVERABLE_META_COLS}
               FROM pilot_deliverables d
               WHERE d.workspace_slug = $1
               ORDER BY d.created_at DESC, d.id COLLATE "C" ASC"#
        ))
        .bind(workspace_slug)
        .fetch_all(&self.pool)
        .await?;
        Ok(Some(rows.into_iter().map(Into::into).collect()))
    }

    async fn deliverable_for_principal(
        &self,
        workspace_slug: &str,
        deliverable_id: &str,
        subject: &str,
        verified_email: Option<&str>,
    ) -> Result<Option<PilotDeliverable>> {
        if !valid_pilot_slug(workspace_slug) || !valid_deliverable_id(deliverable_id) {
            return Ok(None);
        }
        let email = verified_email.and_then(normalize_verified_email);
        if subject.is_empty() && email.is_none() {
            return Ok(None);
        }
        let row: Option<DeliverableRow> = sqlx::query_as(&format!(
            "SELECT {DELIVERABLE_FULL_COLS}
             FROM pilot_deliverables d
             WHERE d.workspace_slug = $1
               AND d.id = $2
               AND EXISTS (
                   SELECT 1 FROM pilot_memberships m
                   WHERE m.workspace_slug = d.workspace_slug
                     AND (
                         ($3 <> '' AND m.match_kind = 'subject' AND m.match_value = $3)
                         OR ($4::text IS NOT NULL AND m.match_kind = 'email' AND m.match_value = $4)
                     )
               )"
        ))
        .bind(workspace_slug)
        .bind(deliverable_id)
        .bind(subject)
        .bind(email)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(Into::into))
    }

    async fn list_deliverables(&self, workspace_slug: &str) -> Result<Vec<PilotDeliverableMeta>> {
        if !valid_pilot_slug(workspace_slug) {
            return Ok(Vec::new());
        }
        let rows: Vec<DeliverableMetaRow> = sqlx::query_as(&format!(
            r#"SELECT {DELIVERABLE_META_COLS}
               FROM pilot_deliverables d
               WHERE d.workspace_slug = $1
               ORDER BY d.created_at DESC, d.id COLLATE "C" ASC"#
        ))
        .bind(workspace_slug)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    async fn deliverable(
        &self,
        workspace_slug: &str,
        deliverable_id: &str,
    ) -> Result<Option<PilotDeliverable>> {
        if !valid_pilot_slug(workspace_slug) || !valid_deliverable_id(deliverable_id) {
            return Ok(None);
        }
        let row: Option<DeliverableRow> = sqlx::query_as(&format!(
            "SELECT {DELIVERABLE_FULL_COLS}
             FROM pilot_deliverables d
             WHERE d.workspace_slug = $1 AND d.id = $2"
        ))
        .bind(workspace_slug)
        .bind(deliverable_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(Into::into))
    }

    async fn put_deliverable(
        &self,
        actor: Option<Credential<'_>>,
        input: PilotDeliverableInput,
        now: i64,
    ) -> Result<PilotDeliverableMeta> {
        let (meta, bytes) = input.validate()?;
        let mut tx = self.pool.begin().await?;
        if let Some(actor) = actor {
            check_credential(&mut tx, actor).await?;
        }
        let exists: Option<i32> =
            sqlx::query_scalar("SELECT 1 FROM pilot_workspaces WHERE slug = $1 FOR SHARE")
                .bind(&meta.workspace_slug)
                .fetch_optional(&mut *tx)
                .await?;
        if exists.is_none() {
            return Err(StoreError::NotFound);
        }
        let row: DeliverableMetaRow = sqlx::query_as(
            "INSERT INTO pilot_deliverables
                (id, workspace_slug, title, summary, filename, content_type, sha256, size_bytes, data, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
             ON CONFLICT (workspace_slug, id) DO UPDATE SET
                title = EXCLUDED.title,
                summary = EXCLUDED.summary,
                filename = EXCLUDED.filename,
                content_type = EXCLUDED.content_type,
                sha256 = EXCLUDED.sha256,
                size_bytes = EXCLUDED.size_bytes,
                data = EXCLUDED.data,
                created_at = EXCLUDED.created_at
             RETURNING id, workspace_slug, title, summary, filename, content_type, sha256::text, size_bytes, created_at",
        )
        .bind(&meta.id)
        .bind(&meta.workspace_slug)
        .bind(&meta.title)
        .bind(&meta.summary)
        .bind(&meta.filename)
        .bind(&meta.content_type)
        .bind(&meta.sha256)
        .bind(meta.size_bytes)
        .bind(&bytes)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(row.into())
    }

    async fn delete_deliverable(
        &self,
        actor: Option<Credential<'_>>,
        workspace_slug: &str,
        deliverable_id: &str,
    ) -> Result<bool> {
        if !valid_pilot_slug(workspace_slug) || !valid_deliverable_id(deliverable_id) {
            return Ok(false);
        }
        let mut tx = self.pool.begin().await?;
        if let Some(actor) = actor {
            check_credential(&mut tx, actor).await?;
        }
        let result =
            sqlx::query("DELETE FROM pilot_deliverables WHERE workspace_slug = $1 AND id = $2")
                .bind(workspace_slug)
                .bind(deliverable_id)
                .execute(&mut *tx)
                .await?;
        tx.commit().await?;
        Ok(result.rows_affected() != 0)
    }
}
