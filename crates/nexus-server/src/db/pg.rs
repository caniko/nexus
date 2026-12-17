use super::*;
mod admin;
mod live;
mod pilots;
#[cfg(feature = "brick-dandi")]
use nexus_core::bundle::merge_unique_metadata;
use nexus_core::parse_json;
use sqlx::{Connection, PgConnection, PgPool, Postgres, Transaction, postgres::PgPoolOptions};
use std::time::Duration;

const RECONCILE_LOCK_TIMEOUT: Duration = Duration::from_secs(30);

fn effective_lock_timeout_ms(timeout: Duration) -> i32 {
    timeout.as_millis().clamp(1, i32::MAX as u128) as i32
}

#[test]
fn reconcile_lock_timeout_fits_postgres_milliseconds() {
    assert_eq!(effective_lock_timeout_ms(Duration::ZERO), 1);
    assert_eq!(effective_lock_timeout_ms(Duration::from_secs(30)), 30_000);
    assert_eq!(
        effective_lock_timeout_ms(Duration::from_secs(30 * 86_400)),
        i32::MAX
    );
    assert_eq!(effective_lock_timeout_ms(Duration::MAX), i32::MAX);
}

pub struct PgStore {
    pub pool: PgPool,
    reconcile_lock_timeout: Duration,
    live_listener: tokio::sync::OnceCell<live::Listener>,
}

struct PgReconcileSession(PgConnection);

#[async_trait]
impl TokenReconcileSession for PgReconcileSession {
    async fn principal_by_subject(
        &mut self,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<Principal>> {
        principal_by_subject(&mut self.0, issuer, subject).await
    }

    async fn provision_principal(
        &mut self,
        id: &str,
        issuer: &str,
        subject: &str,
    ) -> Result<Principal> {
        provision_principal(&mut self.0, id, issuer, subject).await
    }

    async fn token(&mut self, id: &str) -> Result<Option<Token>> {
        token(&mut self.0, id).await
    }

    async fn create_managed_token(&mut self, token: Token) -> Result<()> {
        if !token.is_managed() {
            return Err(StoreError::Unauthorized);
        }
        let mut tx = self.0.begin().await?;
        let active: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM principals WHERE id=$1 AND issuer=$2 AND disabled_at IS NULL FOR SHARE",
        )
        .bind(&token.principal_id)
        .bind(WORKLOAD_PRINCIPAL_ISSUER)
        .fetch_optional(&mut *tx)
        .await?;
        if active.is_none() {
            return Err(StoreError::Unauthorized);
        }
        insert_token(&mut tx, token).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn pending_managed_tokens(&mut self) -> Result<Vec<Token>> {
        Ok(sqlx::query_as(&format!(
            "SELECT {TOKEN_COLS} FROM api_tokens WHERE managed_name IS NOT NULL AND (revoked_at IS NULL OR managed_cleaned_at IS NULL)",
        ))
        .fetch_all(&mut self.0)
        .await?)
    }

    async fn record_managed_reader_gid(
        &mut self,
        id: &str,
        managed_name: &str,
        gid: i64,
    ) -> Result<()> {
        let result = sqlx::query("UPDATE api_tokens SET managed_reader_gid=$3 WHERE id=$1 AND managed_name=$2 AND revoked_at IS NULL AND (managed_reader_gid IS NULL OR managed_reader_gid=$3)")
            .bind(id).bind(managed_name).bind(gid).execute(&mut self.0).await?;
        if result.rows_affected() != 1 {
            return Err(StoreError::Conflict);
        }
        Ok(())
    }

    async fn revoke_managed_token(
        &mut self,
        id: &str,
        managed_name: &str,
        now: i64,
        cleaned: bool,
    ) -> Result<()> {
        sqlx::query("UPDATE api_tokens SET revoked_at=COALESCE(revoked_at,$3), managed_cleaned_at=CASE WHEN $4 THEN COALESCE(managed_cleaned_at,$3) ELSE managed_cleaned_at END WHERE id=$1 AND managed_name=$2")
            .bind(id).bind(managed_name).bind(now).bind(cleaned).execute(&mut self.0).await?;
        Ok(())
    }

    async fn mark_managed_token_cleaned(
        &mut self,
        id: &str,
        managed_name: &str,
        now: i64,
    ) -> Result<()> {
        sqlx::query("UPDATE api_tokens SET managed_cleaned_at=COALESCE(managed_cleaned_at,$3) WHERE id=$1 AND managed_name=$2 AND revoked_at IS NOT NULL")
            .bind(id).bind(managed_name).bind(now).execute(&mut self.0).await?;
        Ok(())
    }
}

impl PgStore {
    pub fn from_pool(pool: PgPool) -> Self {
        Self {
            pool,
            reconcile_lock_timeout: RECONCILE_LOCK_TIMEOUT,
            live_listener: Default::default(),
        }
    }

    pub async fn connect(url: &str) -> anyhow::Result<Self> {
        Ok(Self::from_pool(
            PgPoolOptions::new()
                .max_connections(12)
                .acquire_timeout(Duration::from_secs(5))
                .connect(url)
                .await?,
        ))
    }

    pub fn with_reconcile_lock_timeout(mut self, timeout: Duration) -> Self {
        self.reconcile_lock_timeout = timeout;
        self
    }

    pub async fn migrate(&self) -> anyhow::Result<()> {
        sqlx::migrate!("../../migrations").run(&self.pool).await?;
        admin::backfill(&self.pool).await?;
        Ok(())
    }
}

// Shared by review, publication and outreach writes. This protects the
// cross-table gate even when one side does not exist yet. ponytail: lock per
// Dandiset if independent moderation writes ever become a bottleneck.
async fn disclosure_lock(tx: &mut Transaction<'_, Postgres>, track: &TrackConfig) -> Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(810479122, hashtext($1))")
        .bind(&track.id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

fn found(rows: sqlx::postgres::PgQueryResult) -> Result<()> {
    if rows.rows_affected() == 0 {
        Err(StoreError::NotFound)
    } else {
        Ok(())
    }
}

const REVIEW_COLS: &str =
    "track_id,id::text, owner, dandiset_id::text, state, published_at, document::text";
const AUDIT_COLS: &str = "track_id,id::text, owner, NULL::text AS dandiset_id, 'pending'::text AS state, published_at, document::text";
const TOKEN_COLS: &str = "id,principal_id,digest::text,scopes,subject_allowlist,expires_at,revoked_at,track_scope,managed_name,managed_output_path,managed_cleaned_at,managed_reader_gid,last_used_at";

async fn principal_by_subject(
    db: impl sqlx::PgExecutor<'_>,
    issuer: &str,
    subject: &str,
) -> Result<Option<Principal>> {
    Ok(sqlx::query_as(
        "SELECT id, issuer, subject, disabled_at FROM principals WHERE issuer=$1 AND subject=$2",
    )
    .bind(issuer)
    .bind(subject)
    .fetch_optional(db)
    .await?)
}

async fn provision_principal(
    db: impl sqlx::PgExecutor<'_>,
    id: &str,
    issuer: &str,
    subject: &str,
) -> Result<Principal> {
    Ok(sqlx::query_as(
        "INSERT INTO principals (id,issuer,subject,admin_search) VALUES ($1,$2,$3,$4)
        ON CONFLICT (issuer,subject) DO UPDATE SET subject=EXCLUDED.subject
        RETURNING id,issuer,subject,disabled_at",
    )
    .bind(id)
    .bind(issuer)
    .bind(subject)
    .bind(&admin::principal_search(id, issuer, subject)[..])
    .fetch_one(db)
    .await?)
}

async fn token(db: impl sqlx::PgExecutor<'_>, id: &str) -> Result<Option<Token>> {
    Ok(
        sqlx::query_as(&format!("SELECT {TOKEN_COLS} FROM api_tokens WHERE id=$1"))
            .bind(id)
            .fetch_optional(db)
            .await?,
    )
}

async fn insert_token(tx: &mut PgConnection, v: Token) -> Result<()> {
    let search = admin::token_search(&v);
    sqlx::query("INSERT INTO api_tokens (id,principal_id,digest,scopes,subject_allowlist,expires_at,revoked_at,track_scope,managed_name,managed_output_path,managed_cleaned_at,managed_reader_gid,last_used_at,admin_search)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)")
        .bind(v.id).bind(v.principal_id).bind(v.digest).bind(v.scopes).bind(v.subject_allowlist)
        .bind(v.expires_at).bind(v.revoked_at).bind(v.track_scope)
        .bind(v.managed_name).bind(v.managed_output_path).bind(v.managed_cleaned_at).bind(v.managed_reader_gid)
        .bind(v.last_used_at).bind(&search[..]).execute(tx).await?;
    Ok(())
}

#[derive(sqlx::FromRow)]
struct StoredEntry {
    track_id: String,
    id: String,
    owner: String,
    dandiset_id: Option<String>,
    state: String,
    published_at: Option<i64>,
    document: String,
}

impl StoredEntry {
    fn decode(self) -> Result<Entry> {
        Ok(Entry {
            track_id: self.track_id,
            id: self.id,
            owner: self.owner,
            dandiset_id: self.dandiset_id,
            state: self.state,
            published_at: self.published_at,
            document: parse_json(self.document.as_bytes())?,
        })
    }
}

async fn check_credential(
    tx: &mut Transaction<'_, Postgres>,
    credential: Credential<'_>,
) -> Result<Option<Token>> {
    let disabled: Option<Option<i64>> =
        sqlx::query_scalar("SELECT disabled_at FROM principals WHERE id=$1 FOR SHARE")
            .bind(credential.principal_id)
            .fetch_optional(&mut **tx)
            .await?;
    if disabled != Some(None) {
        return Err(StoreError::Unauthorized);
    }
    if let Some(id) = credential.session_id {
        check_session(tx, credential.principal_id, id).await?;
    }
    let token = if let Some(id) = credential.token_id {
        let token: Token = sqlx::query_as(&format!(
            "SELECT {TOKEN_COLS} FROM api_tokens WHERE id=$1 AND principal_id=$2 FOR SHARE",
        ))
        .bind(id)
        .bind(credential.principal_id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(StoreError::Unauthorized)?;
        if token.revoked_at.is_some() || token.expires_at.is_some_and(|t| t <= nexus_core::now()) {
            return Err(StoreError::Unauthorized);
        }
        Some(token)
    } else {
        None
    };
    credential.check_expiry()?;
    Ok(token)
}

async fn check_session(
    tx: &mut Transaction<'_, Postgres>,
    principal_id: &str,
    session_id: &str,
) -> Result<()> {
    let expiry: Option<i64> = sqlx::query_scalar(
        "SELECT expires_at FROM web_sessions WHERE id=$1 AND principal_id=$2 FOR SHARE",
    )
    .bind(session_id)
    .bind(principal_id)
    .fetch_optional(&mut **tx)
    .await?;
    if expiry.is_none_or(|at| at <= nexus_core::now()) {
        return Err(StoreError::Unauthorized);
    }
    Ok(())
}

async fn lock_session_revoker(
    tx: &mut Transaction<'_, Postgres>,
    principal_id: &str,
    session_id: &str,
) -> Result<()> {
    // Serialize revocations by owner before locking their caller sessions:
    // otherwise two callers could each lock the session the other deletes.
    sqlx::query("SELECT 1 FROM principals WHERE id=$1 AND disabled_at IS NULL FOR NO KEY UPDATE")
        .bind(principal_id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(StoreError::Unauthorized)?;
    check_session(tx, principal_id, session_id).await
}

#[cfg(any(
    feature = "brick-subject-review",
    feature = "brick-audit",
    feature = "brick-disclosure"
))]
async fn check_write(
    tx: &mut Transaction<'_, Postgres>,
    credential: Credential<'_>,
    track: &TrackConfig,
    subject: Option<&str>,
) -> Result<()> {
    if let Some(token) = check_credential(tx, credential).await? {
        token.check_scope(&track.id, subject)?;
    }
    Ok(())
}

fn entries_sql(kind: TrackKind, suffix: &str) -> String {
    let (columns, table) = if kind == TrackKind::Audit {
        (AUDIT_COLS, "audit_bundles")
    } else {
        (REVIEW_COLS, "reviews")
    };
    format!("SELECT {columns} FROM {table} {suffix}")
}

async fn feedback_docs(
    executor: impl sqlx::PgExecutor<'_>,
    track: &TrackConfig,
    subject: Option<&str>,
    public_only: bool,
) -> Result<Vec<Value>> {
    if !cfg!(feature = "brick-disclosure") || !track.disclosure {
        return Ok(vec![]);
    }
    let relation = if public_only {
        "v_public_feedback"
    } else {
        "feedback"
    };
    sqlx::query_scalar::<_, String>(&format!(
        "SELECT document::text FROM {relation} WHERE track_id=$1
         AND ($2::text IS NULL OR dandiset_id=$2) ORDER BY id COLLATE \"C\""
    ))
    .bind(&track.id)
    .bind(subject)
    .fetch_all(executor)
    .await?
    .into_iter()
    .map(|doc| parse_json(doc.as_bytes()).map_err(Into::into))
    .collect()
}

async fn set_statement_timeout(
    tx: &mut Transaction<'_, Postgres>,
    deadline: tokio::time::Instant,
) -> Result<()> {
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        return Err(StoreError::Backend(anyhow::anyhow!(
            "public highlights projection deadline exceeded"
        )));
    }
    sqlx::query("SELECT set_config('statement_timeout', $1, true)")
        .bind(format!(
            "{}ms",
            remaining.as_millis().clamp(1, i32::MAX as u128)
        ))
        .execute(&mut **tx)
        .await?;
    Ok(())
}

#[async_trait]
impl NexusStore for PgStore {
    fn pilots(&self) -> Option<&dyn PilotStore> {
        Some(self)
    }

    async fn admin_review_page(&self, query: &AdminEntryQuery<'_>) -> Result<AdminPage<Entry>> {
        self.admin_entry_page(query, false).await
    }

    async fn admin_audit_page(&self, query: &AdminEntryQuery<'_>) -> Result<AdminPage<Entry>> {
        self.admin_entry_page(query, true).await
    }

    async fn admin_principal_page(
        &self,
        q: &str,
        page: u32,
        page_size: usize,
    ) -> Result<AdminPage<Principal>> {
        admin::principal_page(&self.pool, q, page, page_size).await
    }

    async fn admin_token_page(
        &self,
        query: &AdminTokenQuery<'_>,
    ) -> Result<AdminPage<(Token, Option<String>)>> {
        admin::token_page(&self.pool, query).await
    }

    async fn touch_token_last_used(
        &self,
        token_id: &str,
        now: i64,
        min_interval_secs: i64,
    ) -> Result<()> {
        sqlx::query(
            "WITH target AS (
            SELECT id FROM api_tokens
            WHERE id=$1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > $2)
            AND (last_used_at IS NULL OR last_used_at <= $2::bigint::numeric - $3::bigint::numeric)
            FOR UPDATE SKIP LOCKED
        )
        UPDATE api_tokens SET last_used_at=$2 FROM target WHERE api_tokens.id=target.id",
        )
        .bind(token_id)
        .bind(now)
        .bind(min_interval_secs)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    fn live(&self) -> Option<&dyn LiveStore> {
        Some(self)
    }

    fn highlights_invalidations(&self) -> tokio::sync::mpsc::Receiver<HighlightsInvalidation> {
        use HighlightsInvalidation::{Disconnected, Refresh};
        use sqlx::postgres::PgListener;
        use std::time::Duration;
        use tokio::{sync::mpsc, time::timeout};

        let pool = self.pool.clone();
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(async move {
            let listen = async {
                const INITIAL: Duration = Duration::from_millis(250);
                const IDLE: Duration = Duration::from_secs(30);
                const PROBE: Duration = Duration::from_secs(5);
                let mut delay = INITIAL;
                loop {
                    let result: anyhow::Result<()> = async {
                        let mut listener = PgListener::connect_with(&pool).await?;
                        listener.eager_reconnect(false);
                        timeout(PROBE, listener.listen("nexus_public_highlights")).await??;
                        delay = INITIAL;
                        // Catch commits between the initial projection and LISTEN.
                        if tx.send(Refresh).await.is_err() {
                            return Ok(());
                        }
                        loop {
                            match timeout(IDLE, listener.try_recv()).await {
                                Ok(Ok(Some(_))) => {
                                    if tx.send(Refresh).await.is_err() {
                                        return Ok(());
                                    }
                                }
                                Ok(Ok(None)) => {
                                    anyhow::bail!("public highlights listener disconnected")
                                }
                                Ok(Err(error)) => return Err(error.into()),
                                // Probe this session without registering another SQLx subscription.
                                Err(_) => {
                                    timeout(PROBE, sqlx::query("SELECT 1").execute(&mut listener))
                                        .await??;
                                }
                            }
                        }
                    }
                    .await;
                    let Err::<(), _>(error) = result else { break };
                    if tx.send(Disconnected).await.is_err() {
                        break;
                    }
                    tracing::warn!(%error, "public highlights listener failed; reconnecting");
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(Duration::from_secs(30));
                }
            };
            tokio::select! {
                _ = tx.closed() => {},
                _ = listen => {},
            }
        });
        rx
    }

    async fn public_highlights(
        &self,
        tracks: &[TrackConfig],
        public_origin: &str,
        timeout: Duration,
    ) -> Result<HighlightsSnapshot> {
        use highlights::{AuditRow, Projection, ReviewRow};

        // Leave time for PostgreSQL to cancel a blocked statement and roll back.
        let query_budget = timeout.saturating_mul(4) / 5;
        let query_deadline = tokio::time::Instant::now()
            + if timeout.is_zero() {
                query_budget
            } else {
                query_budget.max(Duration::from_millis(1))
            };
        let mut tx = tokio::time::timeout_at(query_deadline, self.pool.begin())
            .await
            .map_err(|_| {
                StoreError::Backend(anyhow::anyhow!(
                    "public highlights projection deadline exceeded"
                ))
            })??;
        // A concurrent publication must not mix counts and artifact data from different snapshots.
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await?;
        let origin = public_origin.trim_end_matches('/');
        let mut projection = Projection::default();
        let (sorrel, phemus) = highlights::selected_tracks(tracks);
        for track in sorrel.into_iter().chain(phemus) {
            match track.kind {
                TrackKind::Dandi | TrackKind::SubjectReview => {
                    set_statement_timeout(&mut tx, query_deadline).await?;
                    let reviews = sqlx::query_as::<_, ReviewRow>(
                        "SELECT r.id::text, r.dandiset_id, r.published_at,
                                r.published_dandiset_name AS name, r.mode, a.*, f.*
                         FROM v_latest_reviews r
                         CROSS JOIN LATERAL (
                             SELECT count(*) AS assets_total,
                                    count(*) FILTER (WHERE document->>'open_status' = 'ok') AS assets_opened
                             FROM review_assets a WHERE (a.track_id, a.review_id) = (r.track_id, r.id)
                         ) a
                         CROSS JOIN LATERAL (
                             SELECT count(*) AS published_findings,
                                    count(*) FILTER (WHERE human_verified) AS human_verified_findings
                             FROM findings f WHERE (f.track_id, f.review_id) = (r.track_id, r.id)
                         ) f
                         WHERE r.track_id = $1",
                    )
                    .bind(&track.id)
                    .fetch_all(&mut *tx)
                    .await?;
                    for r in reviews {
                        projection.review(track, origin, r)?;
                    }
                    if cfg!(feature = "brick-disclosure") && track.disclosure {
                        set_statement_timeout(&mut tx, query_deadline).await?;
                        let feedback = sqlx::query_scalar::<_, Option<String>>(
                            "SELECT document->>'units_corrected' FROM v_public_feedback
                             WHERE track_id = $1 AND status = 'republished'",
                        )
                        .bind(&track.id)
                        .fetch_all(&mut *tx)
                        .await?;
                        for units in feedback {
                            projection
                                .republished_feedback(units.and_then(|value| value.parse().ok()));
                        }
                    }
                }
                TrackKind::LiveFeed => {}
                TrackKind::Audit => {
                    #[cfg(feature = "brick-audit")]
                    let verified = {
                        use futures_util::TryStreamExt;
                        use nexus_core::bundle::MetricTable;
                        use std::collections::HashMap;

                        let mut counts = HashMap::<String, u64>::new();
                        if !track.metric_tables.is_empty() {
                            set_statement_timeout(&mut tx, query_deadline).await?;
                            let mut artifacts = sqlx::query_as::<_, (String, String, Vec<u8>)>(
                                "SELECT a.bundle_id::text, a.path, art.data
                                 FROM audit_artifacts a
                                 JOIN audit_bundles b ON (b.track_id, b.id) = (a.track_id, a.bundle_id)
                                 JOIN artifacts art ON art.sha256 = a.sha256
                                 WHERE a.track_id = $1 AND a.path = ANY($2)
                                   AND b.published_at IS NOT NULL",
                            )
                            .bind(&track.id)
                            .bind(&track.metric_tables)
                            .fetch(&mut *tx);
                            while let Some((id, path, bytes)) = artifacts.try_next().await? {
                                if MetricTable::parse(&path, &bytes).is_ok() {
                                    *counts.entry(id).or_default() += 1;
                                }
                            }
                        }
                        counts
                    };
                    set_statement_timeout(&mut tx, query_deadline).await?;
                    let audits = sqlx::query_as::<_, AuditRow>(
                        "SELECT b.id::text, b.document->>'title' AS title, b.published_at, a.moat_sha
                         FROM audit_bundles b
                         CROSS JOIN LATERAL (
                             SELECT (array_agg(sha256::text ORDER BY path COLLATE \"C\")
                                        FILTER (WHERE path = 'moat_metrics.csv'
                                                    OR right(path, length('/moat_metrics.csv')) = '/moat_metrics.csv'))[1]
                                        AS moat_sha
                             FROM audit_artifacts a WHERE (a.track_id, a.bundle_id) = (b.track_id, b.id)
                         ) a
                         WHERE b.track_id = $1 AND b.published_at IS NOT NULL",
                    )
                    .bind(&track.id)
                    .fetch_all(&mut *tx)
                    .await?;
                    for a in audits {
                        #[cfg(feature = "brick-audit")]
                        let metric_tables_verified = verified.get(&a.id).copied().unwrap_or(0);
                        #[cfg(not(feature = "brick-audit"))]
                        let metric_tables_verified = 0;
                        projection.audit(track, origin, a, metric_tables_verified)?;
                    }
                }
            }
        }
        let moat = if let Some(sha) = projection.moat_sha() {
            set_statement_timeout(&mut tx, query_deadline).await?;
            Some(
                sqlx::query_scalar::<_, Vec<u8>>("SELECT data FROM artifacts WHERE sha256 = $1")
                    .bind(sha)
                    .fetch_one(&mut *tx)
                    .await?,
            )
        } else {
            None
        };
        tx.commit().await?;
        Ok(projection.finish(moat.as_deref()))
    }

    async fn ready(&self) -> Result<()> {
        let migrated: bool = sqlx::query_scalar(
            "SELECT to_regclass('public.audit_bundles') IS NOT NULL
                AND to_regclass('public.api_tokens_managed_uncleaned') IS NOT NULL
                AND to_regclass('public.live_values') IS NOT NULL
                AND NOT EXISTS (
                    SELECT 1 FROM (VALUES
                        ('public.api_tokens', 'last_used_at'),
                        ('public.api_tokens', 'admin_search'),
                        ('public.principals', 'admin_search'),
                        ('public.reviews', 'admin_search'),
                        ('public.audit_bundles', 'admin_search'),
                        ('public.ship_state', 'routing_fingerprint'),
                        ('public.live_values', 'payload_within_budget'),
                        ('public.live_value_history', 'payload_within_budget'),
                        ('public.developments', 'payload_within_budget')
                    ) AS required(relation, column_name)
                    WHERE NOT EXISTS (
                        SELECT 1 FROM pg_attribute
                        WHERE attrelid = to_regclass(required.relation)
                            AND attname = required.column_name AND NOT attisdropped
                    )
                )",
        )
        .fetch_one(&self.pool)
        .await?;
        if !migrated {
            return Err(StoreError::Backend(anyhow::anyhow!(
                "database not migrated"
            )));
        }
        Ok(())
    }

    async fn principal_by_subject(&self, issuer: &str, subject: &str) -> Result<Option<Principal>> {
        principal_by_subject(&self.pool, issuer, subject).await
    }

    async fn principal(&self, id: &str) -> Result<Option<Principal>> {
        Ok(
            sqlx::query_as("SELECT id, issuer, subject, disabled_at FROM principals WHERE id=$1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    async fn provision_principal(
        &self,
        id: &str,
        issuer: &str,
        subject: &str,
    ) -> Result<Principal> {
        provision_principal(&self.pool, id, issuer, subject).await
    }

    async fn disable(&self, actor: Credential<'_>, id: &str, now: i64) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        // Lock both rows in one order so mutual or self-offboarding cannot
        // deadlock while upgrading the acting principal's shared lock.
        sqlx::query("SELECT id FROM principals WHERE id IN ($1,$2) ORDER BY id FOR NO KEY UPDATE")
            .bind(actor.principal_id)
            .bind(id)
            .fetch_all(&mut *tx)
            .await?;
        check_credential(&mut tx, actor).await?;
        found(
            sqlx::query(
                "UPDATE principals SET disabled_at=COALESCE(disabled_at,$2)
                         WHERE id=$1",
            )
            .bind(id)
            .bind(now)
            .execute(&mut *tx)
            .await?,
        )?;
        sqlx::query("DELETE FROM web_sessions WHERE principal_id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn enable_principal(&self, actor: Credential<'_>, id: &str) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        // Use the same lock order as disable.
        sqlx::query("SELECT id FROM principals WHERE id IN ($1,$2) ORDER BY id FOR NO KEY UPDATE")
            .bind(actor.principal_id)
            .bind(id)
            .fetch_all(&mut *tx)
            .await?;
        check_credential(&mut tx, actor).await?;
        found(
            sqlx::query("UPDATE principals SET disabled_at=NULL WHERE id=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?,
        )?;
        tx.commit().await?;
        Ok(())
    }

    async fn list_principals(&self) -> Result<Vec<Principal>> {
        Ok(
            sqlx::query_as("SELECT id,issuer,subject,disabled_at FROM principals ORDER BY id")
                .fetch_all(&self.pool)
                .await?,
        )
    }

    async fn create_session(&self, v: Session, now: i64) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        // Serialize with disable before touching session rows.
        sqlx::query("SELECT 1 FROM principals WHERE id=$1 AND disabled_at IS NULL FOR SHARE")
            .bind(&v.principal_id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(StoreError::Unauthorized)?;
        sqlx::query("DELETE FROM web_sessions WHERE expires_at<=$1")
            .bind(now)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO web_sessions (id,principal_id,csrf,reviewer,pilot,phemus_user,verified_email,expires_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
        )
        .bind(v.id)
        .bind(v.principal_id)
        .bind(v.csrf)
        .bind(v.reviewer)
        .bind(v.pilot)
        .bind(v.phemus_user)
        .bind(v.verified_email)
        .bind(v.expires_at)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn session(&self, id: &str) -> Result<Option<Session>> {
        Ok(sqlx::query_as("SELECT id::text, principal_id, csrf, reviewer, pilot, phemus_user, verified_email, expires_at FROM web_sessions WHERE id=$1")
            .bind(id).fetch_optional(&self.pool).await?)
    }

    async fn delete_session(&self, id: &str) -> Result<()> {
        sqlx::query("DELETE FROM web_sessions WHERE id=$1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn list_sessions(&self, principal_id: &str, now: i64) -> Result<Vec<SessionInfo>> {
        Ok(sqlx::query_as(
            r#"SELECT id::text, expires_at FROM web_sessions
               WHERE principal_id=$1 AND expires_at>$2
               ORDER BY expires_at DESC, id COLLATE "C" ASC"#,
        )
        .bind(principal_id)
        .bind(now)
        .fetch_all(&self.pool)
        .await?)
    }

    async fn delete_other_session(
        &self,
        principal_id: &str,
        current_session_id: &str,
        target_session_id: &str,
        now: i64,
    ) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        lock_session_revoker(&mut tx, principal_id, current_session_id).await?;
        let deleted = sqlx::query(
            "DELETE FROM web_sessions WHERE principal_id=$1 AND id<>$2 AND id=$3 AND expires_at>$4",
        )
        .bind(principal_id)
        .bind(current_session_id)
        .bind(target_session_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(deleted.rows_affected() != 0)
    }

    async fn delete_other_sessions(
        &self,
        principal_id: &str,
        current_session_id: &str,
    ) -> Result<u64> {
        let mut tx = self.pool.begin().await?;
        lock_session_revoker(&mut tx, principal_id, current_session_id).await?;
        let deleted = sqlx::query("DELETE FROM web_sessions WHERE principal_id=$1 AND id<>$2")
            .bind(principal_id)
            .bind(current_session_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(deleted.rows_affected())
    }

    async fn create_token(&self, actor: Credential<'_>, mut v: Token) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        check_credential(&mut tx, actor).await?;
        if v.principal_id != actor.principal_id {
            return Err(StoreError::Unauthorized);
        }
        v.managed_name = None;
        v.managed_output_path = None;
        v.managed_cleaned_at = None;
        v.managed_reader_gid = None;
        insert_token(&mut tx, v).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn token(&self, id: &str) -> Result<Option<Token>> {
        token(&self.pool, id).await
    }

    async fn tokens(&self, principal: &str) -> Result<Vec<Token>> {
        Ok(sqlx::query_as(&format!(
            "SELECT {TOKEN_COLS} FROM api_tokens WHERE principal_id=$1 ORDER BY id",
        ))
        .bind(principal)
        .fetch_all(&self.pool)
        .await?)
    }

    async fn all_tokens(&self) -> Result<Vec<Token>> {
        Ok(
            sqlx::query_as(&format!("SELECT {TOKEN_COLS} FROM api_tokens ORDER BY id"))
                .fetch_all(&self.pool)
                .await?,
        )
    }

    async fn revoke_token(
        &self,
        actor: Credential<'_>,
        id: &str,
        now: i64,
        admin: bool,
    ) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        check_credential(&mut tx, actor).await?;
        found(
            sqlx::query(
                "UPDATE api_tokens SET revoked_at=COALESCE(revoked_at,$3)
                 WHERE id=$1 AND (principal_id=$2 OR $4) AND managed_name IS NULL",
            )
            .bind(id)
            .bind(actor.principal_id)
            .bind(now)
            .bind(admin)
            .execute(&mut *tx)
            .await?,
        )?;
        tx.commit().await?;
        Ok(())
    }

    async fn begin_token_reconciliation(&self) -> Result<Box<dyn TokenReconcileSession + '_>> {
        // Never return a session holding an advisory lock to the pool, even on cancellation.
        let ms = effective_lock_timeout_ms(self.reconcile_lock_timeout);
        let effective = Duration::from_millis(ms as u64);
        let deadline = effective.saturating_add(Duration::from_secs(5));
        match tokio::time::timeout(deadline, async {
            let mut connection = PgConnection::connect_with(&self.pool.connect_options()).await?;
            sqlx::query("SELECT set_config('lock_timeout', $1, false)")
                .bind(format!("{ms}ms"))
                .execute(&mut connection)
                .await?;
            sqlx::query("SELECT pg_advisory_lock($1)")
                .bind(0x6e78_7774_7265_636f_i64)
                .execute(&mut connection)
                .await?;
            sqlx::query("RESET lock_timeout")
                .execute(&mut connection)
                .await?;
            Ok::<_, sqlx::Error>(connection)
        })
        .await
        {
            Ok(Ok(connection)) => return Ok(Box::new(PgReconcileSession(connection))),
            Ok(Err(error))
                if !error
                    .as_database_error()
                    .is_some_and(|error| error.code().as_deref() == Some("55P03")) =>
            {
                return Err(error.into());
            }
            _ => {}
        }
        Err(StoreError::Backend(anyhow::anyhow!(
            "timed out waiting for workload token reconciliation lock"
        )))
    }
    #[cfg(any(feature = "brick-subject-review", feature = "brick-audit"))]
    async fn put(
        &self,
        credential: Credential<'_>,
        track: &TrackConfig,
        value: Package,
    ) -> Result<bool> {
        let (id, upload, files) = value.parts(track.kind)?;
        let audit = track.kind == TrackKind::Audit;
        let canonical = value.canonical_json();
        let mut tx = self.pool.begin().await?;
        if !audit {
            disclosure_lock(&mut tx, track).await?;
        }
        check_write(&mut tx, credential, track, value.subject()).await?;
        let admin = admin::EntryProjection::new(id, &track.id, value.subject(), &upload.doc, audit);
        let inserted = match &value {
            #[cfg(feature = "brick-subject-review")]
            Package::Review(r) => {
                let ident = &r.review.dandiset.id;
                if let Some(previous) = &r.review.supersedes {
                    let exists: bool = sqlx::query_scalar(
                        "SELECT EXISTS (SELECT 1 FROM reviews WHERE id=$1 AND dandiset_id=$2 AND track_id=$3)",
                    )
                    .bind(previous)
                    .bind(ident)
                    .bind(&track.id)
                    .fetch_one(&mut *tx)
                    .await?;
                    if !exists || previous == id {
                        return Err(StoreError::Conflict);
                    }
                }
                sqlx::query("INSERT INTO dandisets (id,track_id) VALUES ($1,$2) ON CONFLICT DO NOTHING")
                    .bind(ident)
                    .bind(&track.id)
                    .execute(&mut *tx)
                    .await?;
                #[cfg(feature = "brick-disclosure")]
                {
                let pending: Vec<String> = sqlx::query_scalar(
                    "SELECT f.document::text FROM feedback f JOIN feedback_reviews fr ON (fr.track_id,fr.feedback_id)=(f.track_id,f.id)
                     WHERE fr.review_id=$1 AND fr.track_id=$2",
                )
                .bind(id)
                .bind(&track.id)
                .fetch_all(&mut *tx)
                .await?;
                for doc in pending {
                    let record: FeedbackRecord =
                        serde_json::from_value(parse_json(doc.as_bytes())?)
                            .map_err(nexus_core::Error::from)?;
                    record.check_review(id, &r.review)?;
                }
                }
                sqlx::query(
                    "INSERT INTO reviews (id,dandiset_id,owner,document,supersedes,created_at,track_id,admin_search,admin_created_at,admin_label)
                    VALUES ($1,$2,$3,$4::text::json,$5,$6::text::timestamptz,$7,$8,$9,$10) ON CONFLICT (track_id,id) DO NOTHING",
                )
                .bind(id)
                .bind(ident)
                .bind(credential.principal_id)
                .bind(canonical)
                .bind(&r.review.supersedes)
                .bind(upload.doc["created_at"].as_str())
                .bind(&track.id)
                .bind(&admin.fields[..])
                .bind(admin.sort_key.as_ref().map(|key| &key[..]))
                .bind(&admin.label)
                .execute(&mut *tx)
                .await?
            }
            #[cfg(feature = "brick-audit")]
            Package::Audit(p) => {
                sqlx::query(
                    "INSERT INTO audit_bundles (id,owner,document,created_at,track_id,admin_search,admin_created_at,admin_label)
                VALUES ($1,$2,$3::text::json,$4::text::timestamptz,$5,$6,$7,$8) ON CONFLICT (track_id,id) DO NOTHING",
                )
                .bind(id)
                .bind(credential.principal_id)
                .bind(canonical)
                .bind(&p.manifest.created_at)
                .bind(&track.id)
                .bind(&admin.fields[..])
                .bind(admin.sort_key.as_ref().map(|key| &key[..]))
                .bind(&admin.label)
                .execute(&mut *tx)
                .await?
            }
        };
        if inserted.rows_affected() == 0 {
            let select = if audit {
                "SELECT document::text FROM audit_bundles WHERE id=$1 AND track_id=$2"
            } else {
                "SELECT document::text FROM reviews WHERE id=$1 AND track_id=$2"
            };
            let old: String = sqlx::query_scalar(select)
                .bind(id)
                .bind(&track.id)
                .fetch_one(&mut *tx)
                .await?;
            return replay(&old, canonical);
        }
        #[cfg(feature = "brick-subject-review")]
        if let Some(r) = value.review() {
            let ident = &r.review.dandiset.id;
            for (ordinal, model) in upload.doc["models"]
                .as_array()
                .expect("validated document")
                .iter()
                .enumerate()
            {
                sqlx::query("INSERT INTO review_models VALUES ($1,$2,$3,$4)")
                    .bind(id)
                    .bind(ordinal as i64)
                    .bind(model)
                    .bind(&track.id)
                    .execute(&mut *tx)
                    .await?;
            }
            let mut assets: Vec<_> = upload.doc["assets"]
                .as_array()
                .expect("validated document")
                .iter()
                .collect();
            assets.sort_unstable_by_key(|a| a["asset_id"].as_str());
            for asset in assets {
                let asset_id = asset["asset_id"].as_str();
                sqlx::query("INSERT INTO assets VALUES ($1,$2,$3) ON CONFLICT DO NOTHING")
                    .bind(ident)
                    .bind(asset_id)
                    .bind(&track.id)
                    .execute(&mut *tx)
                    .await?;
                // Bind text explicitly: SQLx's Value parameter defaults to JSONB,
                // which normalizes scientific notation before casting to JSON.
                sqlx::query("INSERT INTO review_assets VALUES ($1,$2,$3,$4::text::json,$5)")
                    .bind(id)
                    .bind(ident)
                    .bind(asset_id)
                    .bind(asset.to_string())
                    .bind(&track.id)
                    .execute(&mut *tx)
                    .await?;
            }
            for f in upload.doc["findings"]
                .as_array()
                .expect("validated document")
            {
                sqlx::query("INSERT INTO findings VALUES ($1,$2,$3,$4,$5,$6)")
                    .bind(id)
                    .bind(f["id"].as_str())
                    .bind(f["asset_id"].as_str())
                    .bind(f["human_verified"].as_bool())
                    .bind(f)
                    .bind(&track.id)
                    .execute(&mut *tx)
                    .await?;
            }
            for i in upload.doc["improvements"]
                .as_array()
                .expect("validated document")
            {
                sqlx::query("INSERT INTO improvements VALUES ($1,$2,$3,$4,$5)")
                    .bind(id)
                    .bind(i["id"].as_str())
                    .bind(i["asset_id"].as_str())
                    .bind(i)
                    .bind(&track.id)
                    .execute(&mut *tx)
                    .await?;
            }
        }
        let mut artifacts: Vec<_> = files.iter().collect();
        artifacts.sort_unstable_by_key(|f| &f.sha256);
        for file in artifacts {
            sqlx::query("INSERT INTO artifacts VALUES ($1,$2) ON CONFLICT DO NOTHING")
                .bind(&file.sha256)
                .bind(&upload.files[&file.path])
                .execute(&mut *tx)
                .await?;
            let statement = if audit {
                "INSERT INTO audit_artifacts VALUES ($1,$2,$3,$4,$5)"
            } else {
                "INSERT INTO review_artifacts VALUES ($1,$2,$3,$4,$5)"
            };
            sqlx::query(statement)
                .bind(id)
                .bind(&file.path)
                .bind(&file.kind)
                .bind(&file.sha256)
                .bind(&track.id)
                .execute(&mut *tx)
                .await?;
        }
        credential.check_expiry()?;
        tx.commit().await?;
        Ok(true)
    }

    async fn entries(
        &self,
        track: &TrackConfig,
        public_only: bool,
        dandiset: Option<&str>,
    ) -> Result<Vec<Entry>> {
        let statement = if track.kind == TrackKind::Audit {
            "WHERE track_id=$3 AND (NOT $1 OR published_at IS NOT NULL) AND $2::text IS NULL ORDER BY id"
        } else {
            "WHERE track_id=$3 AND (NOT $1 OR published_at IS NOT NULL) AND ($2::text IS NULL OR dandiset_id=$2) ORDER BY id"
        };
        sqlx::query_as::<_, StoredEntry>(&entries_sql(track.kind, statement))
            .bind(public_only)
            .bind(dandiset)
            .bind(&track.id)
            .fetch_all(&self.pool)
            .await?
            .into_iter()
            .map(StoredEntry::decode)
            .collect()
    }

    async fn entry(
        &self,
        track: &TrackConfig,
        id: &str,
        public_only: bool,
    ) -> Result<Option<Entry>> {
        sqlx::query_as::<_, StoredEntry>(&entries_sql(
            track.kind,
            "WHERE id=$1 AND (NOT $2 OR published_at IS NOT NULL) AND track_id=$3",
        ))
        .bind(id)
        .bind(public_only)
        .bind(&track.id)
        .fetch_optional(&self.pool)
        .await?
        .map(StoredEntry::decode)
        .transpose()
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
        let mut tx = self.pool.begin().await?;
        disclosure_lock(&mut tx, track).await?;
        check_credential(&mut tx, actor).await?;
        let entry: StoredEntry = sqlx::query_as(&entries_sql(
            track.kind,
            "WHERE id=$1 AND track_id=$2 FOR UPDATE",
        ))
        .bind(id)
        .bind(&track.id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(StoreError::NotFound)?;
        let entry = entry.decode()?;
        let open = if cfg!(feature = "brick-disclosure")
            && track.disclosure
            && matches!(action, Action::Publish)
        {
            sqlx::query_scalar(
                "SELECT EXISTS (
                 SELECT 1 FROM feedback f JOIN feedback_reviews fr ON (fr.track_id,fr.feedback_id)=(f.track_id,f.id)
                  WHERE fr.review_id=$1 AND fr.dandiset_id=$2 AND fr.track_id=$4 AND (
                     f.status='drafted' OR (f.status IN ('sent','reminded','acknowledged','accepted')
                     AND $3 < GREATEST(f.extension_until_epoch, f.publish_eligible_epoch))))",
            )
            .bind(id)
            .bind(&entry.dandiset_id)
            .bind(now)
            .bind(&track.id)
            .fetch_one(&mut *tx)
            .await?
        } else {
            false
        };
        let override_by = open.then(|| override_hold(&approval)).flatten();
        let (state, publication) = transition(
            &entry,
            track.kind,
            action,
            now,
            open && override_by.is_none(),
        )?;
        match track.kind {
            TrackKind::Dandi | TrackKind::SubjectReview => {
                let new_publication = entry.published_at.is_none() && publication.is_some();
                let snapshot = if new_publication {
                    let metadata = sqlx::query_scalar(
                        "SELECT document FROM dandisets WHERE id=$1 AND track_id=$2 FOR SHARE",
                    )
                    .bind(&entry.dandiset_id)
                    .bind(&track.id)
                    .fetch_one(&mut *tx)
                    .await?;
                    approve_snapshot(metadata, approval.dandiset_meta_sha256)?
                } else {
                    None
                };
                let name = snapshot
                    .as_ref()
                    .map(|doc| parse_json(doc.as_bytes()))
                    .transpose()?
                    .as_ref()
                    .and_then(snapshot_name);
                if let Some(reason) = override_by {
                    sqlx::query("INSERT INTO review_hold_overrides VALUES ($1,$2,$3,$4,$5)")
                        .bind(id)
                        .bind(actor.principal_id)
                        .bind(now)
                        .bind(reason)
                        .bind(&track.id)
                        .execute(&mut *tx)
                        .await?;
                }
                sqlx::query("UPDATE reviews SET state=$2,published_at=$3,
                    publication_order=CASE WHEN $3::bigint IS NULL THEN NULL WHEN $4 THEN nextval('review_publication_order') ELSE publication_order END,
                    published_dandiset_snapshot_text=CASE WHEN $3 IS NULL THEN NULL WHEN $4 THEN $5 ELSE published_dandiset_snapshot_text END,
                    published_dandiset_name=CASE WHEN $3 IS NULL THEN NULL WHEN $4 THEN $6 ELSE published_dandiset_name END
                     WHERE id=$1 AND track_id=$7")
                    .bind(id)
                    .bind(state)
                    .bind(publication)
                    .bind(new_publication)
                    .bind(snapshot)
                    .bind(name)
                    .bind(&track.id)
                    .execute(&mut *tx)
                    .await?;
            }
            TrackKind::LiveFeed => return Err(StoreError::NotFound),
            TrackKind::Audit => {
                sqlx::query("UPDATE audit_bundles SET published_at=$2 WHERE id=$1 AND track_id=$3")
                    .bind(id)
                    .bind(publication)
                    .bind(&track.id)
                    .execute(&mut *tx)
                    .await?;
            }
        }
        if matches!(action, Action::Publish | Action::Unpublish) {
            let withdrawn = entry.published_at.is_some() && matches!(action, Action::Unpublish);
            if let Some(origin) = approval.live_origin {
                live::project(&mut tx, track, origin, withdrawn).await?;
            } else if withdrawn {
                live::clear_projection(&mut tx, track).await?;
            }
            sqlx::query("SELECT pg_notify('nexus_public_highlights', '')")
                .execute(&mut *tx)
                .await?;
        }
        tx.commit()
            .await
            .map_err(|error| StoreError::Indeterminate(error.into()))?;
        Ok(())
    }

    async fn metadata(
        &self,
        track: &TrackConfig,
        id: &str,
        public_only: bool,
    ) -> Result<Option<Value>> {
        let statement = if public_only {
            "SELECT published_dandiset_snapshot_text FROM v_public_dandiset_metadata
                WHERE dandiset_id=$1 AND track_id=$2 AND published_dandiset_snapshot_text IS NOT NULL"
        } else {
            "SELECT document FROM dandisets WHERE id=$1 AND track_id=$2 AND document IS NOT NULL"
        };
        sqlx::query_scalar::<_, String>(statement)
            .bind(id)
            .bind(&track.id)
            .fetch_optional(&self.pool)
            .await?
            .map(|doc| parse_json(doc.as_bytes()).map_err(Into::into))
            .transpose()
    }

    #[cfg(feature = "brick-dandi")]
    async fn put_metadata(
        &self,
        credential: Credential<'_>,
        track: &TrackConfig,
        mut m: DandisetMetadata,
    ) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        check_write(&mut tx, credential, track, Some(&m.id)).await?;
        sqlx::query("INSERT INTO dandisets (id,track_id) VALUES ($1,$2) ON CONFLICT DO NOTHING")
            .bind(&m.id)
            .bind(&track.id)
            .execute(&mut *tx)
            .await?;
        let old: Option<String> = sqlx::query_scalar(
            "SELECT document FROM dandisets WHERE id=$1 AND track_id=$2 FOR UPDATE",
        )
        .bind(&m.id)
        .bind(&track.id)
        .fetch_one(&mut *tx)
        .await?;
        if let Some(old) = &old {
            merge_unique_metadata(&parse_json(old.as_bytes())?, &mut m.doc);
        }
        DandisetMetadata::validate(&m.id, m.doc.clone())?;
        let document = canonical_text(&m.doc)?;
        parse_json(document.as_bytes())?;
        sqlx::query("UPDATE dandisets SET document=$2 WHERE id=$1 AND track_id=$3")
            .bind(m.id)
            .bind(document)
            .bind(&track.id)
            .execute(&mut *tx)
            .await?;
        credential.check_expiry()?;
        tx.commit().await?;
        Ok(old.is_none())
    }

    async fn artifact(
        &self,
        track: &TrackConfig,
        sha: &str,
        public_only: bool,
    ) -> Result<Option<Blob>> {
        let (relation, table, id) = if track.kind == TrackKind::Audit {
            ("audit_artifacts", "audit_bundles", "bundle_id")
        } else {
            ("review_artifacts", "reviews", "review_id")
        };
        let sql = format!("SELECT a.path,a.kind,b.data FROM {relation} a JOIN {table} r ON (r.track_id,r.id)=(a.track_id,a.{id})
            JOIN artifacts b ON a.sha256=b.sha256
            WHERE a.sha256=$1 AND (NOT $2 OR r.published_at IS NOT NULL) AND a.track_id=$3
            ORDER BY (a.kind='report_html' OR a.path ~* '\\.html?$') DESC, a.path COLLATE \"C\" DESC LIMIT 1");
        Ok(sqlx::query_as(&sql)
            .bind(sha)
            .bind(public_only)
            .bind(&track.id)
            .fetch_optional(&self.pool)
            .await?)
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
        let mut tx = self.pool.begin().await?;
        disclosure_lock(&mut tx, track).await?;
        check_write(&mut tx, credential, track, Some(&record.subject_id)).await?;
        let id = &record.feedback_id;
        let old: Option<String> =
            sqlx::query_scalar("SELECT document::text FROM feedback WHERE id=$1 AND track_id=$2")
                .bind(id)
                .bind(&track.id)
                .fetch_optional(&mut *tx)
                .await?;
        if let Some(old) = &old {
            let old = parse_json(old.as_bytes())?;
            FeedbackRecord::check_update(&old, &doc)?;
            if old == doc {
                return Ok(false);
            }
        }
        #[cfg(feature = "brick-subject-review")]
        {
            let rows: Vec<(String, String, Option<i64>)> = sqlx::query_as(
            "SELECT id::text,document::text,published_at FROM reviews WHERE id::text=ANY($1) AND track_id=$2",
        )
        .bind(&record.subject.review_ids)
        .bind(&track.id)
        .fetch_all(&mut *tx)
        .await?;
            for (id, review, published) in rows {
                let review = serde_json::from_value(parse_json(review.as_bytes())?)
                    .map_err(nexus_core::Error::from)?;
                record.check_review(&id, &review)?;
                if published.is_some()
                    && active_hold(doc["status"].as_str(), timers, nexus_core::now())
                {
                    return Err(StoreError::Conflict);
                }
            }
        }
        sqlx::query("INSERT INTO dandisets (id,track_id) VALUES ($1,$2) ON CONFLICT DO NOTHING")
            .bind(&record.subject_id)
            .bind(&track.id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO feedback VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
            ON CONFLICT (track_id,id) DO UPDATE SET document=EXCLUDED.document, status=EXCLUDED.status,
            first_notified_epoch=EXCLUDED.first_notified_epoch, reminder_due_epoch=EXCLUDED.reminder_due_epoch,
            publish_eligible_epoch=EXCLUDED.publish_eligible_epoch, extension_until_epoch=EXCLUDED.extension_until_epoch")
            .bind(id).bind(&record.subject_id).bind(&doc).bind(doc["status"].as_str())
            .bind(timers.first).bind(timers.due).bind(timers.eligible).bind(timers.extension).bind(&track.id).execute(&mut *tx).await?;
        for (ordinal, event) in record.events.iter().enumerate() {
            sqlx::query(
                "INSERT INTO feedback_events VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING",
            )
            .bind(id)
            .bind(ordinal as i64)
            .bind(nexus_core::epoch(&event.at)?)
            .bind(&doc["events"][ordinal])
            .bind(&track.id)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query("DELETE FROM feedback_reviews WHERE feedback_id=$1 AND track_id=$2")
            .bind(id)
            .bind(&track.id)
            .execute(&mut *tx)
            .await?;
        for review in record.subject.review_ids {
            sqlx::query("INSERT INTO feedback_reviews VALUES ($1,$2,$3,$4)")
                .bind(id)
                .bind(review)
                .bind(&record.subject_id)
                .bind(&track.id)
                .execute(&mut *tx)
                .await?;
        }
        credential.check_expiry()?;
        sqlx::query("SELECT pg_notify('nexus_public_highlights', '')")
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(old.is_none())
    }

    async fn feedback(
        &self,
        track: &TrackConfig,
        dandiset: Option<&str>,
        public_only: bool,
    ) -> Result<Vec<Value>> {
        feedback_docs(&self.pool, track, dandiset, public_only).await
    }

    #[cfg(feature = "brick-disclosure")]
    async fn feedback_record(
        &self,
        track: &TrackConfig,
        id: &str,
    ) -> Result<Option<(String, Value)>> {
        Ok(
            sqlx::query_as("SELECT dandiset_id,document FROM feedback WHERE track_id=$1 AND id=$2")
                .bind(&track.id)
                .bind(id)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    async fn public_results(
        &self,
        track: &TrackConfig,
        limit: Option<i64>,
        offset: i64,
    ) -> Result<Vec<ResultRow>> {
        let columns = RESULT_COLUMNS
            .iter()
            .map(|col| format!("{col}::text"))
            .collect::<Vec<_>>()
            .join(",");
        Ok(sqlx::query_scalar(&format!(
            r#"SELECT ARRAY[{columns}] FROM v_result_table
               WHERE track_id=$3 ORDER BY dandiset_id COLLATE "C", review_id COLLATE "C", asset_id COLLATE "C" LIMIT $1 OFFSET $2"#
        )).bind(limit).bind(offset).bind(&track.id).fetch_all(&self.pool).await?)
    }

    async fn public_impact(&self, track: &TrackConfig) -> Result<Value> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await?;
        let score = impact_score(&mut tx, track).await?;
        tx.commit().await?;
        Ok(score)
    }
}

async fn impact_score(tx: &mut Transaction<'_, Postgres>, track: &TrackConfig) -> Result<Value> {
    let entries = sqlx::query_as::<_, StoredEntry>(&format!(
            "SELECT {REVIEW_COLS} FROM v_latest_reviews WHERE track_id=$1 ORDER BY dandiset_id COLLATE \"C\", id COLLATE \"C\""
        )).bind(&track.id).fetch_all(&mut **tx).await?
        .into_iter().map(StoredEntry::decode).collect::<Result<Vec<_>>>()?;
    let feedback = feedback_docs(&mut **tx, track, None, true).await?;
    Ok(impact::score(
        &entries.iter().collect::<Vec<_>>(),
        &feedback.iter().collect::<Vec<_>>(),
    ))
}
