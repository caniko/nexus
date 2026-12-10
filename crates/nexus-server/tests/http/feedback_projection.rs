use async_trait::async_trait;
use nexus_core::{
    DandisetMetadata, HighlightsSnapshot, TrackConfig,
    feedback::{FeedbackRecord, Timers},
};
use nexus_server::{
    db::{
        Action, AdminEntryQuery, AdminPage, AdminTokenQuery, Blob, Credential, Entry,
        HighlightsInvalidation, LiveStore, LiveWrite, MemoryStore, NexusStore, Package, Principal,
        PublicationApproval, Result, ResultRow, Session, SessionInfo, StoreError, Token,
        TokenReconcileSession,
    },
    live::{Development, LiveEvent, LiveValue, ShipState, ValueHistory, ValueKey},
};
use serde_json::Value;
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use tokio::sync::{broadcast, mpsc};

#[derive(Default)]
pub(super) struct FeedbackProjectionStore {
    inner: MemoryStore,
    fail_next_projection: AtomicBool,
    moderation_fault: Option<(String, ModerationFault)>,
}

#[derive(Clone, Copy)]
pub(super) enum ModerationFault {
    Backend,
    Stall,
    Indeterminate,
}

impl FeedbackProjectionStore {
    pub(super) fn with_moderation_fault(id: String, fault: ModerationFault) -> Self {
        Self {
            moderation_fault: Some((id, fault)),
            ..Self::default()
        }
    }
}

macro_rules! delegate_to_memory {
    ($store:ident { $($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)* } $($custom:tt)*) => {
        #[async_trait]
        impl $store for FeedbackProjectionStore {
            $(async fn $name(&self, $($arg: $ty),*) -> Result<$ret> {
                $store::$name(&self.inner, $($arg),*).await
            })*
            $($custom)*
        }
    };
}

delegate_to_memory! {
    NexusStore {
        ready() -> ();
        principal_by_subject(issuer: &str, subject: &str) -> Option<Principal>;
        principal(id: &str) -> Option<Principal>;
        provision_principal(id: &str, issuer: &str, subject: &str) -> Principal;
        disable(actor: Credential<'_>, id: &str, now: i64) -> ();
        enable_principal(actor: Credential<'_>, id: &str) -> ();
        list_principals() -> Vec<Principal>;
        admin_principal_page(q: &str, page: u32, page_size: usize) -> AdminPage<Principal>;
        create_session(session: Session, now: i64) -> ();
        session(id: &str) -> Option<Session>;
        delete_session(id: &str) -> ();
        list_sessions(principal: &str, now: i64) -> Vec<SessionInfo>;
        delete_other_session(principal: &str, current: &str, target: &str, now: i64) -> bool;
        delete_other_sessions(principal: &str, current: &str) -> u64;
        create_token(actor: Credential<'_>, token: Token) -> ();
        token(id: &str) -> Option<Token>;
        touch_token_last_used(id: &str, now: i64, min_interval_secs: i64) -> ();
        tokens(principal: &str) -> Vec<Token>;
        all_tokens() -> Vec<Token>;
        admin_token_page(query: &AdminTokenQuery<'_>) -> AdminPage<(Token, Option<String>)>;
        admin_review_page(query: &AdminEntryQuery<'_>) -> AdminPage<Entry>;
        admin_audit_page(query: &AdminEntryQuery<'_>) -> AdminPage<Entry>;
        revoke_token(actor: Credential<'_>, id: &str, now: i64, admin: bool) -> ();
        begin_token_reconciliation() -> Box<dyn TokenReconcileSession + '_>;
        put(actor: Credential<'_>, track: &TrackConfig, package: Package) -> bool;
        entries(track: &TrackConfig, public: bool, subject: Option<&str>) -> Vec<Entry>;
        entry(track: &TrackConfig, id: &str, public: bool) -> Option<Entry>;
        metadata(track: &TrackConfig, id: &str, public: bool) -> Option<Value>;
        put_metadata(actor: Credential<'_>, track: &TrackConfig, metadata: DandisetMetadata) -> bool;
        artifact(track: &TrackConfig, sha: &str, public: bool) -> Option<Blob>;
        feedback(track: &TrackConfig, subject: Option<&str>, public: bool) -> Vec<Value>;
        feedback_record(track: &TrackConfig, id: &str) -> Option<(String, Value)>;
        public_results(track: &TrackConfig, limit: Option<i64>, offset: i64) -> Vec<ResultRow>;
        public_impact(track: &TrackConfig) -> Value;
        public_highlights(tracks: &[TrackConfig], origin: &str, timeout: Duration) -> HighlightsSnapshot;
    }

    fn live(&self) -> Option<&dyn LiveStore> {
        Some(self)
    }

    fn highlights_invalidations(&self) -> mpsc::Receiver<HighlightsInvalidation> {
        self.inner.highlights_invalidations()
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
        if let Some((target, fault)) = &self.moderation_fault
            && target == id
        {
            return match fault {
                ModerationFault::Backend => {
                    Err(StoreError::Backend(anyhow::anyhow!("moderation failed")))
                }
                ModerationFault::Stall => std::future::pending().await,
                ModerationFault::Indeterminate => {
                    self.inner
                        .moderate(actor, track, id, action, now, approval)
                        .await?;
                    Err(StoreError::Indeterminate(anyhow::anyhow!(
                        "commit acknowledgement lost"
                    )))
                }
            };
        }
        self.inner.moderate(actor, track, id, action, now, approval).await
    }

    async fn put_feedback(
        &self,
        credential: Credential<'_>,
        track: &TrackConfig,
        record: FeedbackRecord,
        timers: Timers,
        doc: Value,
    ) -> Result<bool> {
        let created = self.inner.put_feedback(credential, track, record, timers, doc).await?;
        self.fail_next_projection.store(true, Ordering::Relaxed);
        Ok(created)
    }
}

delegate_to_memory! {
    LiveStore {
        read_values(tracks: &[String], keys: Option<&[ValueKey]>, prefix: Option<&str>, public: bool) -> Vec<LiveValue>;
        values_page(tracks: &[String], prefix: Option<&str>, after: Option<&ValueKey>, limit: u16) -> Vec<LiveValue>;
        history(key: &ValueKey, limit: i64) -> Vec<ValueHistory>;
        read_developments(tracks: &[String], after: Option<i64>, limit: i64, public: bool) -> Vec<Development>;
        write(track: &str, actor: Credential<'_>, values: Vec<LiveValue>, developments: Vec<Development>, emit_if_values_changed: bool) -> LiveWrite;
        subscribe() -> broadcast::Receiver<LiveEvent>;
        ship_state(id: &str) -> ShipState;
        claim_ship_route(id: &str, fingerprint: &str) -> bool;
        save_ship_state(state: ShipState) -> ();
    }

    async fn project_publications(&self, track: &TrackConfig, origin: &str) -> Result<()> {
        if self.fail_next_projection.swap(false, Ordering::Relaxed) {
            return Err(StoreError::Conflict);
        }
        self.inner.project_publications(track, origin).await
    }
}
