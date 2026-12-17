use super::*;
#[cfg(feature = "brick-dandi")]
use nexus_core::bundle::merge_unique_metadata;
use nexus_core::parse_json;
use std::collections::{BTreeMap, HashMap, HashSet};
use tokio::sync::{Mutex, RwLock};

mod live;
mod pilots;

use super::admin::{
    Bounds, audit_title, entry_sort_key, entry_state, matches, principal_fields, principal_status,
    review_label, review_version, token_fields, token_state, token_timestamp,
};

pub struct MemoryStore(
    RwLock<Data>,
    Mutex<()>,
    tokio::sync::broadcast::Sender<()>,
    tokio::sync::broadcast::Sender<crate::live::LiveEvent>,
);

impl Default for MemoryStore {
    fn default() -> Self {
        Self(
            Default::default(),
            Mutex::new(()),
            tokio::sync::broadcast::channel(1).0,
            tokio::sync::broadcast::channel(crate::live::LIVE_EVENT_CAPACITY).0,
        )
    }
}

struct MemoryReconcileSession<'a> {
    store: &'a MemoryStore,
    _lock: tokio::sync::MutexGuard<'a, ()>,
}

#[async_trait]
impl TokenReconcileSession for MemoryReconcileSession<'_> {
    async fn principal_by_subject(
        &mut self,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<Principal>> {
        self.store.principal_by_subject(issuer, subject).await
    }

    async fn provision_principal(
        &mut self,
        id: &str,
        issuer: &str,
        subject: &str,
    ) -> Result<Principal> {
        self.store.provision_principal(id, issuer, subject).await
    }

    async fn token(&mut self, id: &str) -> Result<Option<Token>> {
        self.store.token(id).await
    }

    async fn create_managed_token(&mut self, token: Token) -> Result<()> {
        let mut d = self.store.0.write().await;
        if !token.is_managed()
            || !d
                .principals
                .get(&token.principal_id)
                .is_some_and(|p| p.issuer == WORKLOAD_PRINCIPAL_ISSUER && p.disabled_at.is_none())
        {
            return Err(StoreError::Unauthorized);
        }
        d.insert_token(token)
    }

    async fn pending_managed_tokens(&mut self) -> Result<Vec<Token>> {
        Ok(self
            .store
            .0
            .read()
            .await
            .tokens
            .values()
            .filter(|t| {
                t.managed_name.is_some()
                    && (t.revoked_at.is_none() || t.managed_cleaned_at.is_none())
            })
            .cloned()
            .collect())
    }

    async fn record_managed_reader_gid(
        &mut self,
        id: &str,
        managed_name: &str,
        gid: i64,
    ) -> Result<()> {
        let mut data = self.store.0.write().await;
        let token = data
            .tokens
            .get_mut(id)
            .filter(|t| {
                t.managed_name.as_deref() == Some(managed_name)
                    && t.revoked_at.is_none()
                    && t.managed_reader_gid.is_none_or(|current| current == gid)
            })
            .ok_or(StoreError::Conflict)?;
        token.managed_reader_gid = Some(gid);
        Ok(())
    }

    async fn revoke_managed_token(
        &mut self,
        id: &str,
        managed_name: &str,
        now: i64,
        cleaned: bool,
    ) -> Result<()> {
        if let Some(token) = self
            .store
            .0
            .write()
            .await
            .tokens
            .get_mut(id)
            .filter(|t| t.managed_name.as_deref() == Some(managed_name))
        {
            token.revoked_at.get_or_insert(now);
            if cleaned {
                token.managed_cleaned_at.get_or_insert(now);
            }
        }
        Ok(())
    }

    async fn mark_managed_token_cleaned(
        &mut self,
        id: &str,
        managed_name: &str,
        now: i64,
    ) -> Result<()> {
        if let Some(token) =
            self.store.0.write().await.tokens.get_mut(id).filter(|t| {
                t.managed_name.as_deref() == Some(managed_name) && t.revoked_at.is_some()
            })
        {
            token.managed_cleaned_at.get_or_insert(now);
        }
        Ok(())
    }
}

#[derive(Default)]
struct Data {
    live: live::Data,
    pilots: pilots::Data,
    principals: HashMap<String, Principal>,
    by_subject: HashMap<(String, String), String>,
    sessions: HashMap<String, Session>,
    tokens: BTreeMap<String, Token>,
    tracks: HashMap<String, TrackData>,
    artifacts: HashMap<String, Vec<u8>>,
}

#[derive(Default)]
struct TrackData {
    reviews: BTreeMap<String, Entry>,
    metadata: HashMap<String, Value>,
    snapshots: HashMap<String, Snapshot>,
    publication_order: usize,
    #[cfg(any(feature = "brick-subject-review", feature = "brick-audit"))]
    canonical: HashMap<String, String>,
    #[cfg(feature = "brick-disclosure")]
    feedback: BTreeMap<String, (FeedbackRecord, Timers, Value)>,
}

struct Snapshot {
    order: usize,
    text: Option<String>,
    name: Option<String>,
}

impl Data {
    fn insert_token(&mut self, token: Token) -> Result<()> {
        match self.tokens.entry(token.id.clone()) {
            std::collections::btree_map::Entry::Occupied(_) => Err(StoreError::Conflict),
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(token);
                Ok(())
            }
        }
    }

    fn check_credential(&self, credential: Credential<'_>) -> Result<()> {
        credential.check_expiry()?;
        if self
            .principals
            .get(credential.principal_id)
            .is_none_or(|p| p.disabled_at.is_some())
            || credential.session_id.is_some_and(|id| {
                self.sessions.get(id).is_none_or(|s| {
                    s.principal_id != credential.principal_id || s.expires_at <= nexus_core::now()
                })
            })
            || credential.token_id.is_some_and(|id| {
                self.tokens.get(id).is_none_or(|t| {
                    t.principal_id != credential.principal_id
                        || t.revoked_at.is_some()
                        || t.expires_at.is_some_and(|at| at <= nexus_core::now())
                })
            })
        {
            return Err(StoreError::Unauthorized);
        }
        Ok(())
    }

    #[cfg(any(
        feature = "brick-subject-review",
        feature = "brick-audit",
        feature = "brick-disclosure"
    ))]
    fn check_write(
        &self,
        credential: Credential<'_>,
        track: &TrackConfig,
        subject: Option<&str>,
    ) -> Result<()> {
        self.check_credential(credential)?;
        if let Some(id) = credential.token_id {
            self.tokens[id].check_scope(&track.id, subject)?;
        }
        Ok(())
    }
}

impl TrackData {
    fn public_impact(&self, track: &TrackConfig) -> Value {
        #[cfg(not(feature = "brick-disclosure"))]
        let _ = track;
        #[cfg(feature = "brick-disclosure")]
        let feedback: Vec<_> = self
            .feedback
            .values()
            .filter(|(record, _, doc)| track.disclosure && self.feedback_is_public(record, doc))
            .map(|(_, _, doc)| doc)
            .collect();
        #[cfg(not(feature = "brick-disclosure"))]
        let feedback = vec![];
        impact::score(&self.latest(), &feedback)
    }

    fn snapshot(&self, id: &str) -> Option<&Snapshot> {
        self.reviews
            .values()
            .filter(|r| r.dandiset_id.as_deref() == Some(id))
            .filter_map(|r| self.snapshots.get(&r.id))
            .max_by_key(|snapshot| snapshot.order)
    }

    fn latest(&self) -> Vec<&Entry> {
        let superseded: HashSet<_> = self
            .reviews
            .values()
            .filter(|r| r.published_at.is_some())
            .filter_map(|r| r.document["supersedes"].as_str())
            .collect();
        let mut latest: Vec<_> = self
            .reviews
            .values()
            .filter(|r| r.published_at.is_some() && !superseded.contains(r.id.as_str()))
            .collect();
        latest.sort_unstable_by_key(|r| (&r.dandiset_id, &r.id));
        latest
    }

    #[cfg(feature = "brick-disclosure")]
    fn feedback_is_public(&self, record: &FeedbackRecord, doc: &Value) -> bool {
        matches!(
            doc["status"].as_str(),
            Some("republished" | "no_response_published")
        ) && !record.subject.review_ids.is_empty()
            && record.subject.review_ids.iter().all(|id| {
                self.reviews.get(id).is_some_and(|r| {
                    r.published_at.is_some() && r.dandiset_id.as_ref() == Some(&record.subject_id)
                })
            })
    }
}

impl MemoryStore {
    async fn admin_entry_page(&self, query: &AdminEntryQuery<'_>, audit: bool) -> AdminPage<Entry> {
        let data = self.0.read().await;
        // A SQL ANY filter also treats repeated track IDs as one.
        let track_ids: HashSet<_> = query.track_ids.iter().copied().collect();
        let mut rows: Vec<_> = track_ids
            .into_iter()
            .filter_map(|id| data.tracks.get(id))
            .flat_map(|track| track.reviews.values())
            .filter(|entry| entry.dandiset_id.is_none() == audit)
            .filter(|entry| {
                let state = entry_state(entry);
                (query.state.is_empty() || query.state == state)
                    && (matches(
                        query.q,
                        [
                            &entry.id,
                            &entry.track_id,
                            state,
                            entry.dandiset_id.as_deref().unwrap_or_default(),
                        ],
                    ) || if audit {
                        matches(query.q, [audit_title(&entry.document)])
                    } else {
                        matches(
                            query.q,
                            [review_label(
                                &entry.document,
                                &review_version(&entry.document),
                                entry.published_at.is_some(),
                            )],
                        )
                    })
            })
            .map(|entry| (entry_sort_key(&entry.document), entry))
            .collect();
        rows.sort_unstable_by(|(a, left), (b, right)| {
            b.cmp(a)
                .then_with(|| left.id.cmp(&right.id))
                .then_with(|| left.track_id.cmp(&right.track_id))
        });
        Bounds::new(query.page, query.page_size)
            .select(rows.into_iter(), |(_, entry)| entry.clone())
    }
}

#[async_trait]
impl NexusStore for MemoryStore {
    fn pilots(&self) -> Option<&dyn PilotStore> {
        Some(self)
    }

    async fn admin_review_page(&self, query: &AdminEntryQuery<'_>) -> Result<AdminPage<Entry>> {
        Ok(self.admin_entry_page(query, false).await)
    }

    async fn admin_audit_page(&self, query: &AdminEntryQuery<'_>) -> Result<AdminPage<Entry>> {
        Ok(self.admin_entry_page(query, true).await)
    }

    async fn admin_principal_page(
        &self,
        q: &str,
        page: u32,
        page_size: usize,
    ) -> Result<AdminPage<Principal>> {
        let data = self.0.read().await;
        let mut rows: Vec<_> = data
            .principals
            .values()
            .filter(|p| {
                matches(q, principal_fields(&p.id, &p.issuer, &p.subject))
                    || matches(q, [principal_status(p)])
            })
            .collect();
        rows.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        Ok(Bounds::new(page, page_size).select(rows.into_iter(), Principal::clone))
    }

    async fn admin_token_page(
        &self,
        query: &AdminTokenQuery<'_>,
    ) -> Result<AdminPage<(Token, Option<String>)>> {
        let data = self.0.read().await;
        // The token BTreeMap already iterates in ID order.
        let rows = data.tokens.values().filter_map(|token| {
            if query
                .owner_filter
                .is_some_and(|owner| owner != token.principal_id)
            {
                return None;
            }
            let subject = if query.owner_filter.is_none() {
                data.principals.get(&token.principal_id).map(|p| &p.subject)
            } else {
                None
            };
            (query.q.is_empty()
                || matches(query.q, token_fields(token))
                || matches(
                    query.q,
                    [
                        token_timestamp(token.expires_at),
                        token_timestamp(token.last_used_at),
                    ],
                )
                || matches(query.q, [token_state(token, query.now)])
                || (query.owner_filter.is_none()
                    && matches(
                        query.q,
                        [
                            token.principal_id.as_str(),
                            subject.map_or("", String::as_str),
                        ],
                    )))
            .then_some((token, subject))
        });
        Ok(Bounds::new(query.page, query.page_size)
            .select(rows, |(token, subject)| (token.clone(), subject.cloned())))
    }

    async fn touch_token_last_used(
        &self,
        token_id: &str,
        now: i64,
        min_interval_secs: i64,
    ) -> Result<()> {
        if let Some(token) = self.0.write().await.tokens.get_mut(token_id)
            && token.revoked_at.is_none()
            && token.expires_at.is_none_or(|ts| ts > now)
            && token
                .last_used_at
                .is_none_or(|ts| i128::from(ts) <= i128::from(now) - i128::from(min_interval_secs))
        {
            token.last_used_at = Some(now);
        }
        Ok(())
    }

    fn live(&self) -> Option<&dyn LiveStore> {
        Some(self)
    }

    fn highlights_invalidations(&self) -> tokio::sync::mpsc::Receiver<HighlightsInvalidation> {
        use tokio::sync::{broadcast::error::RecvError, mpsc};

        let mut updates = self.2.subscribe();
        let (tx, rx) = mpsc::channel(1);
        // Catch up on writes made before this subscription.
        let _ = tx.try_send(HighlightsInvalidation::Refresh);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = tx.closed() => break,
                    event = updates.recv() => match event {
                        Ok(()) | Err(RecvError::Lagged(_)) => {
                            let _ = tx.try_send(HighlightsInvalidation::Refresh);
                        }
                        Err(RecvError::Closed) => break,
                    }
                }
            }
        });
        rx
    }

    async fn public_highlights(
        &self,
        tracks: &[TrackConfig],
        public_origin: &str,
        _timeout: Duration,
    ) -> Result<HighlightsSnapshot> {
        use highlights::{AuditRow, Projection, ReviewRow};

        let data = self.0.read().await;
        let origin = public_origin.trim_end_matches('/');
        let mut projection = Projection::default();
        let (sorrel, phemus) = highlights::selected_tracks(tracks);
        for track in sorrel.into_iter().chain(phemus) {
            let Some(d) = data.tracks.get(&track.id) else {
                continue;
            };
            match track.kind {
                TrackKind::Dandi | TrackKind::SubjectReview => {
                    for r in d.latest() {
                        let assets = items(&r.document["assets"]);
                        let findings = items(&r.document["findings"]);
                        projection.review(
                            track,
                            origin,
                            ReviewRow {
                                id: r.id.clone(),
                                dandiset_id: r.dandiset_id.clone().expect("review has a subject"),
                                published_at: r.published_at.expect("latest reviews are published"),
                                name: d.snapshots.get(&r.id).and_then(|s| s.name.clone()),
                                mode: r.document["mode"].as_str().map(str::to_owned),
                                assets_opened: assets
                                    .iter()
                                    .filter(|a| a["open_status"] == "ok")
                                    .count() as i64,
                                assets_total: assets.len() as i64,
                                published_findings: findings.len() as i64,
                                human_verified_findings: findings
                                    .iter()
                                    .filter(|f| f["human_verified"] == true)
                                    .count()
                                    as i64,
                            },
                        )?;
                    }
                    #[cfg(feature = "brick-disclosure")]
                    if track.disclosure {
                        for (record, _, doc) in d.feedback.values() {
                            if doc["status"] == "republished" && d.feedback_is_public(record, doc) {
                                projection.republished_feedback(record.units_corrected);
                            }
                        }
                    }
                }
                TrackKind::LiveFeed => {}
                TrackKind::Audit => {
                    for a in d.reviews.values() {
                        let Some(published_at) = a.published_at else {
                            continue;
                        };
                        let files = items(&a.document["files"]);
                        #[cfg(feature = "brick-audit")]
                        let metric_tables_verified = files
                            .iter()
                            .filter_map(|f| Some((f["path"].as_str()?, f["sha256"].as_str()?)))
                            .filter(|&(path, sha)| {
                                track.metric_tables.iter().any(|table| table == path)
                                    && data.artifacts.get(sha).is_some_and(|bytes| {
                                        nexus_core::bundle::MetricTable::parse(path, bytes).is_ok()
                                    })
                            })
                            .count() as u64;
                        #[cfg(not(feature = "brick-audit"))]
                        let metric_tables_verified = 0;
                        let moat_sha = files
                            .iter()
                            .filter_map(|f| {
                                let path = f["path"].as_str()?;
                                (path == "moat_metrics.csv" || path.ends_with("/moat_metrics.csv"))
                                    .then_some((path, f["sha256"].as_str()?))
                            })
                            .min()
                            .map(|(_, sha)| sha.to_owned());
                        projection.audit(
                            track,
                            origin,
                            AuditRow {
                                id: a.id.clone(),
                                title: a.document["title"]
                                    .as_str()
                                    .expect("validated audit title")
                                    .into(),
                                published_at,
                                moat_sha,
                            },
                            metric_tables_verified,
                        )?;
                    }
                }
            }
        }
        let moat = projection
            .moat_sha()
            .and_then(|sha| data.artifacts.get(sha));
        Ok(projection.finish(moat.map(Vec::as_slice)))
    }

    async fn ready(&self) -> Result<()> {
        Ok(())
    }

    async fn principal_by_subject(&self, issuer: &str, subject: &str) -> Result<Option<Principal>> {
        let d = self.0.read().await;
        Ok(d.by_subject
            .get(&(issuer.to_owned(), subject.to_owned()))
            .and_then(|id| d.principals.get(id))
            .cloned())
    }

    async fn principal(&self, id: &str) -> Result<Option<Principal>> {
        Ok(self.0.read().await.principals.get(id).cloned())
    }

    async fn provision_principal(
        &self,
        id: &str,
        issuer: &str,
        subject: &str,
    ) -> Result<Principal> {
        let mut d = self.0.write().await;
        let key = (issuer.to_owned(), subject.to_owned());
        if let Some(id) = d.by_subject.get(&key) {
            return Ok(d.principals[id].clone());
        }
        if d.principals.contains_key(id) {
            return Err(StoreError::Conflict);
        }
        let principal = Principal {
            id: id.to_owned(),
            issuer: issuer.to_owned(),
            subject: subject.to_owned(),
            disabled_at: None,
        };
        d.by_subject.insert(key, id.to_owned());
        d.principals.insert(id.to_owned(), principal.clone());
        Ok(principal)
    }

    async fn disable(&self, actor: Credential<'_>, id: &str, now: i64) -> Result<()> {
        let mut d = self.0.write().await;
        d.check_credential(actor)?;
        d.principals
            .get_mut(id)
            .ok_or(StoreError::NotFound)?
            .disabled_at
            .get_or_insert(now);
        d.sessions.retain(|_, session| session.principal_id != id);
        Ok(())
    }

    async fn enable_principal(&self, actor: Credential<'_>, id: &str) -> Result<()> {
        let mut d = self.0.write().await;
        d.check_credential(actor)?;
        d.principals
            .get_mut(id)
            .ok_or(StoreError::NotFound)?
            .disabled_at = None;
        Ok(())
    }

    async fn list_principals(&self) -> Result<Vec<Principal>> {
        let mut principals: Vec<_> = self.0.read().await.principals.values().cloned().collect();
        principals.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        Ok(principals)
    }

    async fn create_session(&self, value: Session, now: i64) -> Result<()> {
        let mut d = self.0.write().await;
        d.sessions.retain(|_, s| s.expires_at > now);
        if d.sessions.contains_key(&value.id) {
            return Err(StoreError::Conflict);
        }
        if d.principals
            .get(&value.principal_id)
            .is_none_or(|p| p.disabled_at.is_some())
        {
            return Err(StoreError::Unauthorized);
        }
        d.sessions.insert(value.id.clone(), value);
        Ok(())
    }

    async fn session(&self, id: &str) -> Result<Option<Session>> {
        Ok(self.0.read().await.sessions.get(id).cloned())
    }

    async fn delete_session(&self, id: &str) -> Result<()> {
        self.0.write().await.sessions.remove(id);
        Ok(())
    }

    async fn list_sessions(&self, principal_id: &str, now: i64) -> Result<Vec<SessionInfo>> {
        let mut sessions: Vec<_> = self
            .0
            .read()
            .await
            .sessions
            .values()
            .filter(|s| s.principal_id == principal_id && s.expires_at > now)
            .map(|s| SessionInfo {
                id: s.id.clone(),
                expires_at: s.expires_at,
            })
            .collect();
        sessions.sort_unstable_by(|a, b| {
            b.expires_at
                .cmp(&a.expires_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(sessions)
    }

    async fn delete_other_session(
        &self,
        principal_id: &str,
        current_session_id: &str,
        target_session_id: &str,
        now: i64,
    ) -> Result<bool> {
        let mut data = self.0.write().await;
        data.check_credential(Credential {
            session_id: Some(current_session_id),
            ..Credential::principal(principal_id)
        })?;
        if target_session_id != current_session_id
            && data
                .sessions
                .get(target_session_id)
                .is_some_and(|s| s.principal_id == principal_id && s.expires_at > now)
        {
            data.sessions.remove(target_session_id);
            return Ok(true);
        }
        Ok(false)
    }

    async fn delete_other_sessions(
        &self,
        principal_id: &str,
        current_session_id: &str,
    ) -> Result<u64> {
        let mut data = self.0.write().await;
        data.check_credential(Credential {
            session_id: Some(current_session_id),
            ..Credential::principal(principal_id)
        })?;
        let before = data.sessions.len();
        data.sessions
            .retain(|id, s| id == current_session_id || s.principal_id != principal_id);
        Ok((before - data.sessions.len()) as u64)
    }

    async fn create_token(&self, actor: Credential<'_>, mut token: Token) -> Result<()> {
        let mut d = self.0.write().await;
        d.check_credential(actor)?;
        if token.principal_id != actor.principal_id {
            return Err(StoreError::Unauthorized);
        }
        token.managed_name = None;
        token.managed_output_path = None;
        token.managed_cleaned_at = None;
        token.managed_reader_gid = None;
        d.insert_token(token)
    }

    async fn token(&self, id: &str) -> Result<Option<Token>> {
        Ok(self.0.read().await.tokens.get(id).cloned())
    }

    async fn tokens(&self, principal: &str) -> Result<Vec<Token>> {
        Ok(self
            .0
            .read()
            .await
            .tokens
            .values()
            .filter(|t| t.principal_id == principal)
            .cloned()
            .collect())
    }

    async fn all_tokens(&self) -> Result<Vec<Token>> {
        Ok(self.0.read().await.tokens.values().cloned().collect())
    }

    async fn revoke_token(
        &self,
        actor: Credential<'_>,
        id: &str,
        now: i64,
        admin: bool,
    ) -> Result<()> {
        let mut d = self.0.write().await;
        d.check_credential(actor)?;
        d.tokens
            .get_mut(id)
            .filter(|t| !t.is_managed() && (admin || t.principal_id == actor.principal_id))
            .ok_or(StoreError::NotFound)?
            .revoked_at
            .get_or_insert(now);
        Ok(())
    }

    async fn begin_token_reconciliation(&self) -> Result<Box<dyn TokenReconcileSession + '_>> {
        Ok(Box::new(MemoryReconcileSession {
            store: self,
            _lock: self.1.lock().await,
        }))
    }
    #[cfg(any(feature = "brick-subject-review", feature = "brick-audit"))]
    async fn put(
        &self,
        credential: Credential<'_>,
        track: &TrackConfig,
        value: Package,
    ) -> Result<bool> {
        let (id, upload, files) = value.parts(track.kind)?;
        let canonical = value.canonical_json();
        let mut data = self.0.write().await;
        data.check_write(credential, track, value.subject())?;
        let Data {
            tracks, artifacts, ..
        } = &mut *data;
        let d = tracks.entry(track.id.clone()).or_default();
        if let Some(old) = d.canonical.get(id) {
            return replay(old, canonical);
        }
        let dandiset_id = value.subject().map(str::to_owned);
        #[cfg(feature = "brick-subject-review")]
        if let Some(r) = value.review() {
            let ident = &r.review.dandiset.id;
            #[cfg(feature = "brick-disclosure")]
            for (record, _, _) in d
                .feedback
                .values()
                .filter(|(record, _, _)| record.subject.review_ids.iter().any(|rid| rid == id))
            {
                record.check_review(id, &r.review)?;
            }
            if let Some(supersedes) = &r.review.supersedes
                && d.reviews
                    .get(supersedes)
                    .and_then(|r| r.dandiset_id.as_ref())
                    != Some(ident)
            {
                return Err(StoreError::Conflict);
            }
        }
        credential.check_expiry()?;
        for file in files {
            artifacts
                .entry(file.sha256.clone())
                .or_insert_with(|| upload.files[&file.path].clone());
        }
        d.reviews.insert(
            id.to_owned(),
            Entry {
                track_id: track.id.clone(),
                id: id.to_owned(),
                owner: credential.principal_id.to_owned(),
                dandiset_id,
                state: "pending".into(),
                published_at: None,
                document: upload.doc.clone(),
            },
        );
        d.canonical.insert(id.to_owned(), canonical.to_owned());
        Ok(true)
    }

    async fn entries(
        &self,
        track: &TrackConfig,
        public_only: bool,
        dandiset: Option<&str>,
    ) -> Result<Vec<Entry>> {
        Ok(self
            .0
            .read()
            .await
            .tracks
            .get(&track.id)
            .into_iter()
            .flat_map(|d| d.reviews.values())
            .filter(|e| {
                (!public_only || e.published_at.is_some())
                    && dandiset.is_none_or(|id| e.dandiset_id.as_deref() == Some(id))
            })
            .cloned()
            .collect())
    }

    async fn entry(
        &self,
        track: &TrackConfig,
        id: &str,
        public_only: bool,
    ) -> Result<Option<Entry>> {
        Ok(self
            .0
            .read()
            .await
            .tracks
            .get(&track.id)
            .and_then(|d| d.reviews.get(id))
            .filter(|e| !public_only || e.published_at.is_some())
            .cloned())
    }

    async fn moderate(
        &self,
        actor: Credential<'_>,
        track: &TrackConfig,
        id: &str,
        action: Action,
        now: i64,
        approval: PublicationApproval<'_>,
    ) -> Result<()> {
        let mut data = self.0.write().await;
        data.check_credential(actor)?;
        let d = data.tracks.get_mut(&track.id).ok_or(StoreError::NotFound)?;
        let entry = d.reviews.get(id).ok_or(StoreError::NotFound)?;
        let withdrawn = entry.published_at.is_some() && matches!(action, Action::Unpublish);
        #[cfg(feature = "brick-disclosure")]
        let open = track.disclosure
            && matches!(action, Action::Publish)
            && d.feedback.values().any(|(record, timers, doc)| {
                entry.dandiset_id.as_ref() == Some(&record.subject_id)
                    && record.subject.review_ids.iter().any(|v| v == id)
                    && active_hold(doc["status"].as_str(), *timers, now)
            });
        #[cfg(not(feature = "brick-disclosure"))]
        let open = false;
        let override_by = open.then(|| override_hold(&approval)).flatten();
        let (state, publication) = transition(
            entry,
            track.kind,
            action,
            now,
            open && override_by.is_none(),
        )?;
        if track.kind != TrackKind::Audit {
            if publication.is_none() {
                d.snapshots.remove(id);
            } else if entry.published_at.is_none() {
                let doc = entry
                    .dandiset_id
                    .as_ref()
                    .and_then(|ident| d.metadata.get(ident));
                let text = approve_snapshot(
                    doc.map(canonical_text).transpose()?,
                    approval.dandiset_meta_sha256,
                )?;
                let name = doc.and_then(snapshot_name);
                d.publication_order += 1;
                let order = d.publication_order;
                d.snapshots
                    .insert(id.to_owned(), Snapshot { order, text, name });
            }
        }
        let entry = d.reviews.get_mut(id).ok_or(StoreError::NotFound)?;
        entry.state = state.to_owned();
        entry.published_at = publication;
        if matches!(action, Action::Publish | Action::Unpublish) {
            if let Some(origin) = approval.live_origin {
                live::project(&mut data, &self.3, track, origin, withdrawn);
            } else if withdrawn {
                live::clear_projection(&mut data.live, &self.3, track);
            }
        }
        if override_by.is_some() {
            tracing::info!(
                principal = actor.principal_id,
                track = track.id,
                review = id,
                at = now,
                "review disclosure hold overridden"
            );
        }
        drop(data);
        if matches!(action, Action::Publish | Action::Unpublish) {
            let _ = self.2.send(());
        }
        Ok(())
    }

    async fn metadata(
        &self,
        track: &TrackConfig,
        id: &str,
        public_only: bool,
    ) -> Result<Option<Value>> {
        let data = self.0.read().await;
        let Some(d) = data.tracks.get(&track.id) else {
            return Ok(None);
        };
        if public_only {
            d.snapshot(id)
                .and_then(|snapshot| snapshot.text.as_deref())
                .map(|doc| parse_json(doc.as_bytes()).map_err(Into::into))
                .transpose()
        } else {
            Ok(d.metadata.get(id).cloned())
        }
    }

    #[cfg(feature = "brick-dandi")]
    async fn put_metadata(
        &self,
        credential: Credential<'_>,
        track: &TrackConfig,
        mut metadata: DandisetMetadata,
    ) -> Result<bool> {
        let mut data = self.0.write().await;
        data.check_write(credential, track, Some(&metadata.id))?;
        let d = data.tracks.entry(track.id.clone()).or_default();
        if let Some(old) = d.metadata.get(&metadata.id) {
            merge_unique_metadata(old, &mut metadata.doc);
        }
        DandisetMetadata::validate(&metadata.id, metadata.doc.clone())?;
        let canonical = canonical_text(&metadata.doc)?;
        let document = parse_json(canonical.as_bytes())?;
        credential.check_expiry()?;
        Ok(d.metadata.insert(metadata.id, document).is_none())
    }

    async fn artifact(
        &self,
        track: &TrackConfig,
        sha: &str,
        public_only: bool,
    ) -> Result<Option<Blob>> {
        let d = self.0.read().await;
        let row = d
            .tracks
            .get(&track.id)
            .into_iter()
            .flat_map(|d| d.reviews.values())
            .filter(|e| !public_only || e.published_at.is_some())
            .filter_map(|e| e.document["files"].as_array())
            .flatten()
            .filter(|f| f["sha256"] == sha)
            .max_by_key(|f| {
                (
                    f["kind"] == "report_html" || f["path"].as_str().is_some_and(is_html),
                    f["path"].as_str(),
                )
            });
        Ok(row.and_then(|row| {
            Some(Blob {
                path: row["path"].as_str()?.to_owned(),
                kind: row["kind"].as_str()?.to_owned(),
                data: d.artifacts.get(sha)?.clone(),
            })
        }))
    }

    #[cfg(feature = "brick-disclosure")]
    async fn put_feedback(
        &self,
        credential: Credential<'_>,
        track: &TrackConfig,
        record: FeedbackRecord,
        timers: Timers,
        doc: Value,
    ) -> Result<bool> {
        if !track.disclosure {
            return Err(StoreError::NotFound);
        }
        let mut data = self.0.write().await;
        data.check_write(credential, track, Some(&record.subject_id))?;
        let d = data.tracks.entry(track.id.clone()).or_default();
        if let Some((_, _, old)) = d.feedback.get(&record.feedback_id) {
            FeedbackRecord::check_update(old, &doc)?;
            if old == &doc {
                return Ok(false);
            }
        }
        #[cfg(feature = "brick-subject-review")]
        for id in &record.subject.review_ids {
            if let Some(entry) = d.reviews.get(id) {
                let review = serde_json::from_value(entry.document.clone())
                    .map_err(nexus_core::Error::from)?;
                record.check_review(id, &review)?;
                if entry.published_at.is_some()
                    && active_hold(doc["status"].as_str(), timers, nexus_core::now())
                {
                    return Err(StoreError::Conflict);
                }
            }
        }
        credential.check_expiry()?;
        let created = d
            .feedback
            .insert(record.feedback_id.clone(), (record, timers, doc))
            .is_none();
        drop(data);
        let _ = self.2.send(());
        Ok(created)
    }

    async fn feedback(
        &self,
        track: &TrackConfig,
        dandiset: Option<&str>,
        public_only: bool,
    ) -> Result<Vec<Value>> {
        #[cfg(not(feature = "brick-disclosure"))]
        {
            let _ = (track, dandiset, public_only);
            Ok(vec![])
        }
        #[cfg(feature = "brick-disclosure")]
        {
            let data = self.0.read().await;
            let Some(d) = data.tracks.get(&track.id).filter(|_| track.disclosure) else {
                return Ok(vec![]);
            };
            Ok(d.feedback
                .values()
                .filter(|(record, _, f)| {
                    dandiset.is_none_or(|id| record.subject_id == id)
                        && (!public_only || d.feedback_is_public(record, f))
                })
                .map(|(_, _, doc)| doc.clone())
                .collect())
        }
    }

    #[cfg(feature = "brick-disclosure")]
    async fn feedback_record(
        &self,
        track: &TrackConfig,
        id: &str,
    ) -> Result<Option<(String, Value)>> {
        Ok(self
            .0
            .read()
            .await
            .tracks
            .get(&track.id)
            .and_then(|d| d.feedback.get(id))
            .map(|(record, _, doc)| (record.subject_id.clone(), doc.clone())))
    }

    async fn public_results(
        &self,
        track: &TrackConfig,
        limit: Option<i64>,
        offset: i64,
    ) -> Result<Vec<ResultRow>> {
        let data = self.0.read().await;
        let Some(d) = data.tracks.get(&track.id) else {
            return Ok(vec![]);
        };
        let mut names = HashMap::new();
        let cell = |v: &Value| match v {
            Value::Null => None,
            Value::String(s) => Some(s.clone()),
            _ => Some(v.to_string()),
        };
        d.latest()
            .into_iter()
            .flat_map(|r| {
                let mut assets: Vec<_> = items(&r.document["assets"]).iter().collect();
                assets.sort_unstable_by_key(|a| a["asset_id"].as_str());
                assets.into_iter().map(move |a| (r, a))
            })
            .skip(offset as usize)
            .take(limit.map_or(usize::MAX, |n| n as usize))
            .map(|(r, asset)| {
                let doc = &r.document;
                let id = r.dandiset_id.as_deref().expect("review has Dandiset");
                let name = names
                    .entry(id)
                    .or_insert_with(|| d.snapshot(id).and_then(|snapshot| snapshot.name.as_ref()));
                let findings = || {
                    items(&doc["findings"])
                        .iter()
                        .filter(|f| f["asset_id"] == asset["asset_id"])
                };
                Ok(RESULT_COLUMNS
                    .iter()
                    .map(|&column| match column {
                        "review_id" => Some(r.id.clone()),
                        "dandiset_id" => Some(id.to_owned()),
                        "dandiset_name" => name
                            .cloned()
                            .or_else(|| cell(&doc["dandiset"]["name"]))
                            .or_else(|| Some(id.to_owned())),
                        "version" => cell(&doc["dandiset"]["version"]),
                        "created_at" | "mode" => cell(&doc[column]),
                        "n_findings" => Some(findings().count().to_string()),
                        "n_verified_findings" => Some(
                            findings()
                                .filter(|f| f["human_verified"] == true)
                                .count()
                                .to_string(),
                        ),
                        _ => cell(&asset[column]),
                    })
                    .collect())
            })
            .collect()
    }

    async fn public_impact(&self, track: &TrackConfig) -> Result<Value> {
        let data = self.0.read().await;
        Ok(data
            .tracks
            .get(&track.id)
            .map_or_else(|| impact::score(&[], &[]), |d| d.public_impact(track)))
    }
}

pub(super) fn is_html(path: &str) -> bool {
    path.rsplit_once('.')
        .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("html") || ext.eq_ignore_ascii_case("htm"))
}

#[tokio::test]
async fn token_touch_respects_the_interval_boundary() {
    let store = MemoryStore::default();
    store
        .provision_principal("principal", "test", "reviewer")
        .await
        .unwrap();
    store
        .create_token(
            Credential::principal("principal"),
            Token {
                id: "token".into(),
                principal_id: "principal".into(),
                digest: "a".repeat(64),
                scopes: vec!["reviews:write".into()],
                track_scope: None,
                subject_allowlist: None,
                expires_at: None,
                revoked_at: None,
                last_used_at: None,
                managed_name: None,
                managed_output_path: None,
                managed_cleaned_at: None,
                managed_reader_gid: None,
            },
        )
        .await
        .unwrap();
    for (now, expected) in [(100, 100), (159, 100), (160, 160)] {
        store.touch_token_last_used("token", now, 60).await.unwrap();
        assert_eq!(
            store.token("token").await.unwrap().unwrap().last_used_at,
            Some(expected)
        );
    }
}

#[tokio::test]
async fn admin_audit_page_orders_fractional_legacy_timestamps_in_utc() {
    let store = MemoryStore::default();
    let mut track = TrackData::default();
    // Ingest requires whole seconds, but admin ordering reads stored documents.
    for (id, created) in [
        ("c", "2026-10-04T21:00:02.000000001Z"),
        ("d", "2026-10-04T22:00:02.000000002+01:00"),
    ] {
        track.reviews.insert(
            id.into(),
            Entry {
                id: id.into(),
                track_id: "audit".into(),
                owner: "owner".into(),
                dandiset_id: None,
                state: "pending".into(),
                published_at: None,
                document: serde_json::json!({ "created_at": created, "title": "Legacy STRAẞE" }),
            },
        );
    }
    store.0.write().await.tracks.insert("audit".into(), track);
    let page = store
        .admin_audit_page(&AdminEntryQuery {
            track_ids: &["audit"],
            q: "legacy straße",
            state: "pending",
            page: 0,
            page_size: 50,
        })
        .await
        .unwrap();
    assert_eq!(
        page.rows.into_iter().map(|row| row.id).collect::<Vec<_>>(),
        ["d", "c"]
    );
}
