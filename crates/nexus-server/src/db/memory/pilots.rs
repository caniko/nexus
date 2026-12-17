use super::*;
use crate::db::pilots::{
    PilotDeliverable, PilotDeliverableInput, PilotDeliverableMeta, PilotMatchKind, PilotMembership,
    PilotStore, PilotWorkspace, PilotWorkspaceInput, normalize_match_value,
    normalize_verified_email, valid_deliverable_id, valid_pilot_slug, validate_role_label,
};

#[derive(Default)]
pub(super) struct Data {
    workspaces: BTreeMap<String, PilotWorkspace>,
    memberships: BTreeMap<(String, PilotMatchKind, String), PilotMembership>,
    deliverables: BTreeMap<(String, String), PilotDeliverable>,
}

impl Data {
    fn principal_has_access(
        &self,
        workspace_slug: &str,
        subject: &str,
        verified_email: Option<&str>,
    ) -> bool {
        if subject.is_empty() && verified_email.is_none() {
            return false;
        }
        if !subject.is_empty()
            && self.memberships.contains_key(&(
                workspace_slug.to_owned(),
                PilotMatchKind::Subject,
                subject.to_owned(),
            ))
        {
            return true;
        }
        if let Some(email) = verified_email.and_then(normalize_verified_email)
            && self.memberships.contains_key(&(
                workspace_slug.to_owned(),
                PilotMatchKind::Email,
                email,
            ))
        {
            return true;
        }
        false
    }

    fn deliverables_for_slug(&self, workspace_slug: &str) -> Vec<PilotDeliverableMeta> {
        let mut items: Vec<_> = self
            .deliverables
            .values()
            .filter(|d| d.meta.workspace_slug == workspace_slug)
            .map(|d| d.meta.clone())
            .collect();
        items.sort_unstable_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        items
    }
}

#[async_trait]
impl PilotStore for MemoryStore {
    async fn workspaces_for_principal(
        &self,
        subject: &str,
        verified_email: Option<&str>,
    ) -> Result<Vec<PilotWorkspace>> {
        let data = self.0.read().await;
        let normalized_email = verified_email.and_then(normalize_verified_email);
        let mut out: Vec<_> = data
            .pilots
            .workspaces
            .values()
            .filter(|w| {
                data.pilots
                    .principal_has_access(&w.slug, subject, normalized_email.as_deref())
            })
            .cloned()
            .collect();
        out.sort_unstable_by(|a, b| a.slug.cmp(&b.slug));
        Ok(out)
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
        let data = self.0.read().await;
        if !data
            .pilots
            .principal_has_access(slug, subject, verified_email)
        {
            return Ok(None);
        }
        Ok(data.pilots.workspaces.get(slug).cloned())
    }

    async fn list_all_workspaces(&self) -> Result<Vec<PilotWorkspace>> {
        let data = self.0.read().await;
        Ok(data.pilots.workspaces.values().cloned().collect())
    }

    async fn workspace(&self, slug: &str) -> Result<Option<PilotWorkspace>> {
        if !valid_pilot_slug(slug) {
            return Ok(None);
        }
        Ok(self.0.read().await.pilots.workspaces.get(slug).cloned())
    }

    async fn upsert_workspace(
        &self,
        actor: Option<Credential<'_>>,
        input: PilotWorkspaceInput,
        now: i64,
    ) -> Result<PilotWorkspace> {
        let input = input.validate()?;
        let mut data = self.0.write().await;
        if let Some(actor) = actor {
            data.check_credential(actor)?;
        }
        let created_at = data
            .pilots
            .workspaces
            .get(&input.slug)
            .map_or(now, |existing| existing.created_at);
        let workspace = PilotWorkspace {
            slug: input.slug.clone(),
            title: input.title,
            organization: input.organization,
            status: input.status,
            onboarding_summary: input.onboarding_summary,
            scope_notes: input.scope_notes,
            created_at,
            updated_at: now,
        };
        data.pilots.workspaces.insert(input.slug, workspace.clone());
        Ok(workspace)
    }

    async fn list_memberships(&self, workspace_slug: &str) -> Result<Vec<PilotMembership>> {
        if !valid_pilot_slug(workspace_slug) {
            return Ok(Vec::new());
        }
        let data = self.0.read().await;
        Ok(data
            .pilots
            .memberships
            .values()
            .filter(|m| m.workspace_slug == workspace_slug)
            .cloned()
            .collect())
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
        let mut data = self.0.write().await;
        if let Some(actor) = actor {
            data.check_credential(actor)?;
        }
        if !data.pilots.workspaces.contains_key(workspace_slug) {
            return Err(StoreError::NotFound);
        }
        let key = (workspace_slug.to_owned(), match_kind, match_value.clone());
        let created_at = data
            .pilots
            .memberships
            .get(&key)
            .map_or(now, |existing| existing.created_at);
        let membership = PilotMembership {
            workspace_slug: workspace_slug.to_owned(),
            match_kind,
            match_value,
            role_label,
            created_at,
        };
        data.pilots.memberships.insert(key, membership.clone());
        Ok(membership)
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
        let mut data = self.0.write().await;
        if let Some(actor) = actor {
            data.check_credential(actor)?;
        }
        let removed = data
            .pilots
            .memberships
            .remove(&(workspace_slug.to_owned(), match_kind, match_value))
            .is_some();
        Ok(removed)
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
        let data = self.0.read().await;
        if !data.pilots.workspaces.contains_key(workspace_slug)
            || !data
                .pilots
                .principal_has_access(workspace_slug, subject, verified_email)
        {
            return Ok(None);
        }
        Ok(Some(data.pilots.deliverables_for_slug(workspace_slug)))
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
        let data = self.0.read().await;
        if !data
            .pilots
            .principal_has_access(workspace_slug, subject, verified_email)
        {
            return Ok(None);
        }
        Ok(data
            .pilots
            .deliverables
            .get(&(workspace_slug.to_owned(), deliverable_id.to_owned()))
            .cloned())
    }

    async fn list_deliverables(&self, workspace_slug: &str) -> Result<Vec<PilotDeliverableMeta>> {
        if !valid_pilot_slug(workspace_slug) {
            return Ok(Vec::new());
        }
        Ok(self
            .0
            .read()
            .await
            .pilots
            .deliverables_for_slug(workspace_slug))
    }

    async fn deliverable(
        &self,
        workspace_slug: &str,
        deliverable_id: &str,
    ) -> Result<Option<PilotDeliverable>> {
        if !valid_pilot_slug(workspace_slug) || !valid_deliverable_id(deliverable_id) {
            return Ok(None);
        }
        Ok(self
            .0
            .read()
            .await
            .pilots
            .deliverables
            .get(&(workspace_slug.to_owned(), deliverable_id.to_owned()))
            .cloned())
    }

    async fn put_deliverable(
        &self,
        actor: Option<Credential<'_>>,
        input: PilotDeliverableInput,
        now: i64,
    ) -> Result<PilotDeliverableMeta> {
        let (mut meta, bytes) = input.validate()?;
        meta.created_at = now;
        let mut data = self.0.write().await;
        if let Some(actor) = actor {
            data.check_credential(actor)?;
        }
        if !data.pilots.workspaces.contains_key(&meta.workspace_slug) {
            return Err(StoreError::NotFound);
        }
        data.pilots.deliverables.insert(
            (meta.workspace_slug.clone(), meta.id.clone()),
            PilotDeliverable {
                meta: meta.clone(),
                data: bytes,
            },
        );
        Ok(meta)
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
        let mut data = self.0.write().await;
        if let Some(actor) = actor {
            data.check_credential(actor)?;
        }
        Ok(data
            .pilots
            .deliverables
            .remove(&(workspace_slug.to_owned(), deliverable_id.to_owned()))
            .is_some())
    }
}
