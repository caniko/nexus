use super::*;
use crate::db::projection::{self, Projection};
use crate::live::{
    Development, LiveEvent, LiveValue, ShipState, ValueAction, ValueHistory, ValueKey,
};
use sqlx::{postgres::PgListener, types::Json};
use tokio::{sync::broadcast, time::timeout};

const CHANNEL: &str = "nexus_live_events";
const PROBE: Duration = Duration::from_secs(5);

pub(super) struct Listener {
    events: broadcast::Sender<LiveEvent>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn listen(pool: &PgPool) -> Result<PgListener> {
    let mut listener = PgListener::connect_with(pool).await?;
    listener.eager_reconnect(false);
    timeout(PROBE, listener.listen(CHANNEL))
        .await
        .map_err(|error| StoreError::Backend(error.into()))??;
    Ok(listener)
}

async fn notify(tx: &mut Transaction<'_, Postgres>, event: LiveEvent) -> Result<()> {
    sqlx::query("SELECT pg_notify($1,$2)")
        .bind(CHANNEL)
        .bind(serde_json::to_string(&event).map_err(|e| StoreError::Backend(e.into()))?)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

// Sequence numbers must be committed in allocation order for replay and shipping.
async fn write_lock(tx: &mut Transaction<'_, Postgres>) -> Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(810479123)")
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn upsert(tx: &mut Transaction<'_, Postgres>, mut value: LiveValue) -> Result<bool> {
    #[derive(sqlx::FromRow)]
    struct Existing {
        #[sqlx(flatten)]
        value: LiveValue,
        same_json: bool,
    }
    let old: Option<Existing> = sqlx::query_as(
        "SELECT *, value_json=$3 AND provenance_json=$4 AS same_json
         FROM live_values WHERE track_id=$1 AND key=$2",
    )
    .bind(&value.track)
    .bind(&value.data.key)
    .bind(&value.data.value)
    .bind(&value.data.provenance)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some(old) = old {
        if value.source_origin != old.value.source_origin {
            return Err(StoreError::Conflict);
        }
        value.advance_local_observation(old.value.observed_at);
        match value.classify_update_with_json(&old.value, old.same_json) {
            ValueAction::Skip => return Ok(false),
            ValueAction::RefreshObservation => {
                sqlx::query(
                    "UPDATE live_values SET as_of=greatest(as_of,$3), observed_at=$4 WHERE track_id=$1 AND key=$2",
                )
                .bind(&value.track)
                .bind(&value.data.key)
                .bind(value.data.as_of)
                .bind(value.observed_at)
                .execute(&mut **tx)
                .await?;
                if value.data.is_public {
                    notify(
                        tx,
                        LiveEvent::Value {
                            track: value.track,
                            key: value.data.key,
                        },
                    )
                    .await?;
                }
                return Ok(false);
            }
            ValueAction::Store => {
                if old.value.data.is_public && !value.data.is_public {
                    // Wake subscribers so the stream closes and the withdrawn value is reloaded.
                    notify(
                        tx,
                        LiveEvent::Value {
                            track: value.track.clone(),
                            key: value.data.key.clone(),
                        },
                    )
                    .await?;
                }
            }
        }
    }
    store_value(tx, value).await?;
    Ok(true)
}

async fn store_value(tx: &mut Transaction<'_, Postgres>, value: LiveValue) -> Result<()> {
    let d = &value.data;
    sqlx::query(
        "INSERT INTO live_values (track_id,key,source_origin,value_json,value_type,unit,label,
         as_of,observed_at,revision,source_url,ttl_secs,provenance_json,is_public,hop_count)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
         ON CONFLICT (track_id,key) DO UPDATE SET source_origin=EXCLUDED.source_origin,value_json=EXCLUDED.value_json,
         value_type=EXCLUDED.value_type,unit=EXCLUDED.unit,label=EXCLUDED.label,
         as_of=EXCLUDED.as_of,observed_at=EXCLUDED.observed_at,revision=EXCLUDED.revision,
         source_url=EXCLUDED.source_url,ttl_secs=EXCLUDED.ttl_secs,
         provenance_json=EXCLUDED.provenance_json,is_public=EXCLUDED.is_public,hop_count=EXCLUDED.hop_count",
    )
    .bind(&value.track).bind(&d.key).bind(&value.source_origin).bind(&d.value)
    .bind(&d.value_type).bind(&d.unit).bind(&d.label).bind(d.as_of).bind(value.observed_at)
    .bind(&d.revision).bind(&d.source_url).bind(d.ttl_secs).bind(&d.provenance)
    .bind(d.is_public).bind(value.hop_count).execute(&mut **tx).await?;
    sqlx::query(
        "INSERT INTO live_value_history (track_id,key,revision,value_json,as_of,observed_at,is_public)
         VALUES ($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(&value.track).bind(&d.key).bind(&d.revision).bind(&d.value)
    .bind(d.as_of).bind(value.observed_at).bind(d.is_public).execute(&mut **tx).await?;
    if d.is_public {
        notify(
            tx,
            LiveEvent::Value {
                track: value.track,
                key: value.data.key,
            },
        )
        .await?;
    }
    Ok(())
}

async fn insert(tx: &mut Transaction<'_, Postgres>, event: Development) -> Result<(i64, bool)> {
    let d = &event.data;
    let existing: Option<(i64, String)> =
        sqlx::query_as("SELECT seq,track_id FROM developments WHERE source_origin=$1 AND id=$2")
            .bind(&event.source_origin)
            .bind(&d.id)
            .fetch_optional(&mut **tx)
            .await?;
    if let Some((seq, track)) = existing {
        return if track == event.track {
            Ok((seq, false))
        } else {
            Err(StoreError::Conflict)
        };
    }
    let seq = sqlx::query_scalar(
        "INSERT INTO developments (id,track_id,kind,title,summary,canonical_url,source_origin,
         hop_count,occurred_at,tags,payload_json,is_public)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING seq",
    )
    .bind(&d.id)
    .bind(&event.track)
    .bind(&d.kind)
    .bind(&d.title)
    .bind(&d.summary)
    .bind(&d.canonical_url)
    .bind(&event.source_origin)
    .bind(event.hop_count)
    .bind(d.occurred_at)
    .bind(Json(&d.tags))
    .bind(&d.payload)
    .bind(d.is_public)
    .fetch_one(&mut **tx)
    .await?;
    if d.is_public {
        notify(tx, LiveEvent::Development).await?;
    }
    Ok((seq, true))
}

pub(super) async fn clear_projection(
    tx: &mut Transaction<'_, Postgres>,
    track: &TrackConfig,
) -> Result<()> {
    if let Some(prefix) = projection::prefix(track.kind) {
        write_lock(tx).await?;
        clear_projection_history(tx, track, prefix).await?;
        remove_projection_values(tx, track, prefix, &[]).await?;
    }
    Ok(())
}

async fn remove_projection_values(
    tx: &mut Transaction<'_, Postgres>,
    track: &TrackConfig,
    prefix: &str,
    retained: &[&str],
) -> Result<bool> {
    let removed: Vec<(String, bool)> = sqlx::query_as(
        "DELETE FROM live_values WHERE track_id=$1 AND starts_with(key,$2)
         AND NOT (key=ANY($3)) RETURNING key, is_public",
    )
    .bind(&track.id)
    .bind(prefix)
    .bind(retained)
    .fetch_all(&mut **tx)
    .await?;
    let changed = !removed.is_empty();
    for (key, public) in removed {
        if public {
            notify(
                tx,
                LiveEvent::Value {
                    track: track.id.clone(),
                    key,
                },
            )
            .await?;
        }
    }
    Ok(changed)
}

async fn clear_projection_history(
    tx: &mut Transaction<'_, Postgres>,
    track: &TrackConfig,
    prefix: &str,
) -> Result<()> {
    sqlx::query("DELETE FROM live_value_history WHERE track_id=$1 AND starts_with(key,$2)")
        .bind(&track.id)
        .bind(prefix)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub(super) async fn project(
    tx: &mut Transaction<'_, Postgres>,
    track: &TrackConfig,
    origin: &str,
    withdrawn: bool,
) -> Result<()> {
    let Some(prefix) = projection::prefix(track.kind) else {
        return Ok(());
    };
    let mut plan = Projection::new(track, origin);
    match track.kind {
        TrackKind::Dandi | TrackKind::SubjectReview => plan.impact(impact_score(tx, track).await?),
        TrackKind::Audit =>
        {
            #[cfg(feature = "brick-audit")]
            if !track.metric_tables.is_empty() {
                let entries: Vec<Entry> = sqlx::query_as::<_, StoredEntry>(&entries_sql(
                    track.kind,
                    "WHERE track_id=$1 AND published_at IS NOT NULL",
                ))
                .bind(&track.id)
                .fetch_all(&mut **tx)
                .await?
                .into_iter()
                .map(StoredEntry::decode)
                .collect::<Result<_>>()?;
                for name in &track.metric_tables {
                    if let Some((entry, sha)) = projection::latest_table(entries.iter(), name) {
                        let bytes: Vec<u8> =
                            sqlx::query_scalar("SELECT data FROM artifacts WHERE sha256=$1")
                                .bind(sha)
                                .fetch_one(&mut **tx)
                                .await?;
                        if let Err(error) = plan.audit(name, entry, sha, &bytes) {
                            tracing::warn!(%error, track = %track.id, "invalid audit projection metric table");
                        }
                    }
                }
            }
        }
        TrackKind::LiveFeed => return Ok(()),
    }
    write_lock(tx).await?;
    if withdrawn {
        clear_projection_history(tx, track, prefix).await?;
    }
    let keys: Vec<_> = plan.values.iter().map(|v| v.data.key.as_str()).collect();
    let mut changed = remove_projection_values(tx, track, prefix, &keys).await?;
    #[derive(sqlx::FromRow)]
    struct Existing {
        #[sqlx(flatten)]
        value: LiveValue,
        same_json: bool,
    }
    let development = plan.development();
    for mut value in plan.values {
        let old: Option<Existing> = sqlx::query_as(
            "SELECT *, value_json=$3 AND provenance_json=$4 AS same_json
             FROM live_values WHERE track_id=$1 AND key=$2",
        )
        .bind(&value.track)
        .bind(&value.data.key)
        .bind(&value.data.value)
        .bind(&value.data.provenance)
        .fetch_optional(&mut **tx)
        .await?;
        if let Some(old) = old
            && projection::same_value_with_json(track.kind, &mut value, &old.value, old.same_json)
            && !withdrawn
        {
            continue;
        }
        store_value(tx, value).await?;
        changed = true;
    }
    if changed {
        insert(tx, development).await?;
    }
    Ok(())
}

#[async_trait]
impl LiveStore for PgStore {
    async fn read_values(
        &self,
        tracks: &[String],
        keys: Option<&[ValueKey]>,
        prefix: Option<&str>,
        public_only: bool,
    ) -> Result<Vec<LiveValue>> {
        if let Some(keys) = keys {
            let (key_tracks, names): (Vec<_>, Vec<_>) = keys
                .iter()
                .map(|k| (k.track.as_str(), k.key.as_str()))
                .unzip();
            return Ok(sqlx::query_as(
                "SELECT v.* FROM unnest($3::text[],$4::text[]) WITH ORDINALITY AS k(track_id,key,ord)
                 JOIN live_values v USING (track_id,key)
                 WHERE (NOT $5 OR v.is_public) AND v.payload_within_budget AND v.track_id=ANY($1)
                 AND ($2::text IS NULL OR starts_with(v.key,$2)) ORDER BY k.ord",
            ).bind(tracks).bind(prefix).bind(key_tracks).bind(names).bind(public_only).fetch_all(&self.pool).await?);
        }
        Ok(sqlx::query_as(
            "SELECT * FROM live_values WHERE (NOT $3 OR is_public) AND payload_within_budget AND track_id=ANY($1)
             AND ($2::text IS NULL OR starts_with(key,$2)) ORDER BY track_id COLLATE \"C\", key COLLATE \"C\"",
        ).bind(tracks).bind(prefix).bind(public_only).fetch_all(&self.pool).await?)
    }

    async fn values_page(
        &self,
        tracks: &[String],
        prefix: Option<&str>,
        after: Option<&ValueKey>,
        limit: u16,
    ) -> Result<Vec<LiveValue>> {
        Ok(sqlx::query_as(
            "SELECT * FROM live_values WHERE is_public AND payload_within_budget AND track_id=ANY($1)
             AND ($2::text IS NULL OR starts_with(key,$2))
             AND ($3::text IS NULL OR (track_id COLLATE \"C\", key COLLATE \"C\") > ($3,$4))
             ORDER BY track_id COLLATE \"C\", key COLLATE \"C\" LIMIT $5",
        )
        .bind(tracks)
        .bind(prefix)
        .bind(after.map(|k| k.track.as_str()))
        .bind(after.map(|k| k.key.as_str()))
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await?)
    }

    async fn history(&self, key: &ValueKey, limit: i64) -> Result<Vec<ValueHistory>> {
        Ok(sqlx::query_as(
            "SELECT h.* FROM live_value_history h JOIN live_values v USING (track_id,key)
             WHERE h.track_id=$1 AND h.key=$2 AND h.is_public AND v.is_public
             AND h.payload_within_budget AND v.payload_within_budget
             ORDER BY h.id DESC LIMIT $3",
        )
        .bind(&key.track)
        .bind(&key.key)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?)
    }

    async fn read_developments(
        &self,
        tracks: &[String],
        after: Option<i64>,
        limit: i64,
        public_only: bool,
    ) -> Result<Vec<Development>> {
        Ok(match after {
            Some(seq) => sqlx::query_as(
                "SELECT * FROM developments WHERE (NOT $4 OR is_public) AND payload_within_budget
                 AND track_id=ANY($1) AND seq>$2 ORDER BY seq LIMIT $3",
            )
            .bind(tracks)
            .bind(seq)
            .bind(limit)
            .bind(public_only)
            .fetch_all(&self.pool)
            .await?,
            None => sqlx::query_as(
                "SELECT * FROM developments WHERE (NOT $3 OR is_public) AND payload_within_budget
                 AND track_id=ANY($1) ORDER BY seq DESC LIMIT $2",
            )
            .bind(tracks)
            .bind(limit)
            .bind(public_only)
            .fetch_all(&self.pool)
            .await?,
        })
    }

    async fn write(
        &self,
        track: &str,
        actor: Credential<'_>,
        values: Vec<LiveValue>,
        developments: Vec<Development>,
        emit_if_values_changed: bool,
    ) -> Result<LiveWrite> {
        let mut tx = self.pool.begin().await?;
        if let Some(token) = check_credential(&mut tx, actor).await? {
            token.check_scope(track, None)?;
        }
        write_lock(&mut tx).await?;
        let mut result = LiveWrite {
            upserted: 0,
            developments: vec![],
        };
        for mut value in values {
            if value.track != track {
                return Err(StoreError::Conflict);
            }
            value.normalize_timestamps();
            result.upserted += usize::from(upsert(&mut tx, value).await?);
        }
        if !emit_if_values_changed || result.upserted > 0 {
            for development in developments {
                if development.track != track {
                    return Err(StoreError::Conflict);
                }
                result
                    .developments
                    .push(insert(&mut tx, development).await?);
            }
        }
        actor.check_expiry()?;
        tx.commit().await?;
        Ok(result)
    }

    async fn subscribe(&self) -> Result<broadcast::Receiver<LiveEvent>> {
        let listener = self
            .live_listener
            .get_or_try_init(|| async {
                let mut connection = listen(&self.pool).await?;
                let pool = self.pool.clone();
                let events = broadcast::channel(crate::live::LIVE_EVENT_CAPACITY).0;
                let tx = events.clone();
                let task = tokio::spawn(async move {
                    use tokio::time::timeout;

                    const IDLE: Duration = Duration::from_secs(30);
                    loop {
                        match timeout(IDLE, connection.try_recv()).await {
                            Ok(Ok(Some(n))) => {
                                if let Ok(event) = serde_json::from_str::<LiveEvent>(n.payload()) {
                                    let _ = tx.send(event);
                                }
                                continue;
                            }
                            Ok(Ok(None)) => {}
                            Ok(Err(error)) => {
                                tracing::warn!(%error, "live event listener disconnected")
                            }
                            Err(_) => {
                                match timeout(
                                    PROBE,
                                    sqlx::query("SELECT 1").execute(&mut connection),
                                )
                                .await
                                {
                                    Ok(Ok(_)) => continue,
                                    Ok(Err(error)) => {
                                        tracing::warn!(%error, "live event listener probe failed")
                                    }
                                    Err(_) => tracing::warn!("live event listener probe timed out"),
                                }
                            }
                        }
                        drop(connection);
                        let _ = tx.send(LiveEvent::Reset);
                        let mut delay = Duration::from_millis(250);
                        connection = loop {
                            tokio::time::sleep(delay).await;
                            match listen(&pool).await {
                                Ok(connection) => break connection,
                                Err(error) => {
                                    tracing::warn!(%error, "live event listener reconnect failed")
                                }
                            }
                            delay = (delay * 2).min(Duration::from_secs(30));
                        };
                        let _ = tx.send(LiveEvent::Reset);
                    }
                });
                Ok::<_, StoreError>(Listener { events, task })
            })
            .await?;
        Ok(listener.events.subscribe())
    }

    async fn project_publications(&self, track: &TrackConfig, origin: &str) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        disclosure_lock(&mut tx, track).await?;
        project(&mut tx, track, origin, false).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn ship_state(&self, id: &str) -> Result<ShipState> {
        Ok(
            sqlx::query_as("SELECT * FROM ship_state WHERE target_id=$1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await?
                .unwrap_or_else(|| ShipState {
                    target_id: id.into(),
                    ..Default::default()
                }),
        )
    }

    async fn claim_ship_route(&self, id: &str, fingerprint: &str) -> Result<bool> {
        let claimed = sqlx::query(
            "INSERT INTO ship_state (target_id, routing_fingerprint, state_version) VALUES ($1, $2, 1)
             ON CONFLICT (target_id) DO UPDATE SET
               last_acked_seq = CASE WHEN ship_state.routing_fingerprint IS NULL THEN 0 ELSE ship_state.last_acked_seq END,
               last_values_digest = CASE WHEN ship_state.routing_fingerprint IS NULL THEN NULL ELSE ship_state.last_values_digest END,
               last_shipped_at = CASE WHEN ship_state.routing_fingerprint IS NULL THEN NULL ELSE ship_state.last_shipped_at END,
               consecutive_failures = CASE WHEN ship_state.routing_fingerprint IS NULL THEN 0 ELSE ship_state.consecutive_failures END,
               next_attempt_at = CASE WHEN ship_state.routing_fingerprint IS NULL THEN NULL ELSE ship_state.next_attempt_at END,
               last_error = CASE WHEN ship_state.routing_fingerprint IS NULL THEN NULL ELSE ship_state.last_error END,
               state_version = ship_state.state_version + CASE WHEN ship_state.routing_fingerprint IS NULL THEN 1 ELSE 0 END,
               routing_fingerprint = EXCLUDED.routing_fingerprint
             WHERE ship_state.routing_fingerprint IS NULL OR ship_state.routing_fingerprint = EXCLUDED.routing_fingerprint",
        ).bind(id).bind(fingerprint).execute(&self.pool).await?;
        Ok(claimed.rows_affected() == 1)
    }

    async fn save_ship_state(&self, s: ShipState) -> Result<()> {
        sqlx::query(
            "INSERT INTO ship_state (target_id,last_acked_seq,last_values_digest,last_shipped_at,
             consecutive_failures,next_attempt_at,last_error,state_version) VALUES ($1,$2,$3,$4,$5,$6,$7,$8::bigint+1)
             ON CONFLICT (target_id) DO UPDATE SET last_acked_seq=EXCLUDED.last_acked_seq,
             last_values_digest=EXCLUDED.last_values_digest,last_shipped_at=EXCLUDED.last_shipped_at,
             consecutive_failures=EXCLUDED.consecutive_failures,next_attempt_at=EXCLUDED.next_attempt_at,
             last_error=EXCLUDED.last_error,state_version=EXCLUDED.state_version
             WHERE ship_state.state_version=$8 AND ship_state.last_acked_seq <= EXCLUDED.last_acked_seq",
        ).bind(s.target_id).bind(s.last_acked_seq).bind(s.last_values_digest).bind(s.last_shipped_at)
        .bind(s.consecutive_failures).bind(s.next_attempt_at).bind(s.last_error).bind(s.state_version)
        .execute(&self.pool).await?;
        Ok(())
    }
}
