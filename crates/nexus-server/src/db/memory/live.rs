use super::*;
use crate::db::projection::{self, Projection};
use crate::live::{
    Development, LiveEvent, LiveValue, ShipState, ValueAction, ValueHistory, ValueKey,
};
use tokio::sync::broadcast;

#[derive(Default)]
pub(super) struct Data {
    values: BTreeMap<(String, String), LiveValue>,
    history: HashMap<(String, String), Vec<(bool, ValueHistory)>>,
    developments: BTreeMap<i64, Development>,
    development_ids: HashMap<(String, String), i64>,
    next_seq: i64,
    ships: HashMap<String, ShipState>,
}

fn upsert(db: &mut Data, events: &broadcast::Sender<LiveEvent>, value: LiveValue) {
    let key = (value.track.clone(), value.data.key.clone());
    let was_public = db.values.get(&key).is_some_and(|old| old.data.is_public);
    db.history
        .entry(key.clone())
        .or_default()
        .push((value.data.is_public, (&value).into()));
    // A withdrawn public value also wakes subscribers so their stream closes.
    if value.data.is_public || was_public {
        let _ = events.send(LiveEvent::Value {
            track: key.0.clone(),
            key: key.1.clone(),
        });
    }
    db.values.insert(key, value);
}

fn insert(
    db: &mut Data,
    events: &broadcast::Sender<LiveEvent>,
    mut development: Development,
) -> (i64, bool) {
    let id = (
        development.source_origin.clone(),
        development.data.id.clone(),
    );
    if let Some(seq) = db.development_ids.get(&id) {
        return (*seq, false);
    }
    db.next_seq += 1;
    development.seq = db.next_seq;
    if development.data.is_public {
        let _ = events.send(LiveEvent::Development);
    }
    db.development_ids.insert(id, development.seq);
    db.developments.insert(development.seq, development);
    (db.next_seq, true)
}

pub(super) fn clear_projection(db: &mut Data, track: &TrackConfig) {
    if let Some(prefix) = projection::prefix(track.kind) {
        let keep = |(id, key): &(String, String)| id != &track.id || !key.starts_with(prefix);
        db.history.retain(|pair, _| keep(pair));
        db.values.retain(|pair, _| keep(pair));
    }
}

pub(super) fn project(
    data: &mut super::Data,
    events: &broadcast::Sender<LiveEvent>,
    track: &TrackConfig,
    origin: &str,
    withdrawn: bool,
) {
    let Some(prefix) = projection::prefix(track.kind) else {
        return;
    };
    let mut plan = Projection::new(track, origin);
    match track.kind {
        TrackKind::Dandi | TrackKind::SubjectReview => plan.impact(
            data.tracks
                .get(&track.id)
                .map_or_else(|| impact::score(&[], &[]), |d| d.public_impact(track)),
        ),
        TrackKind::Audit =>
        {
            #[cfg(feature = "brick-audit")]
            if let Some(d) = data.tracks.get(&track.id) {
                for name in &track.metric_tables {
                    if let Some((entry, sha)) = projection::latest_table(d.reviews.values(), name)
                        && let Some(bytes) = data.artifacts.get(sha)
                        && let Err(error) = plan.audit(name, entry, sha, bytes)
                    {
                        tracing::warn!(%error, track = %track.id, "invalid audit projection metric table");
                    }
                }
            }
        }
        TrackKind::LiveFeed => return,
    }
    let dev = plan.development();
    let db = &mut data.live;
    let withdrawn_key = |id: &str, key: &str| id == track.id && key.starts_with(prefix);
    let mut changed = false;
    if withdrawn {
        db.history.retain(|(id, key), _| !withdrawn_key(id, key));
    }
    let mut removed = Vec::new();
    db.values.retain(|(id, key), _| {
        let keep = !withdrawn_key(id, key) || plan.values.iter().any(|v| v.data.key == *key);
        changed |= !keep;
        if !keep {
            removed.push((id.clone(), key.clone()));
        }
        keep
    });
    // A removed projection value must wake its subscribers, or they keep serving it.
    for (track, key) in removed {
        let _ = events.send(LiveEvent::Value { track, key });
    }
    for mut value in plan.values {
        if let Some(old) = db
            .values
            .get(&(value.track.clone(), value.data.key.clone()))
            && projection::same_value(track.kind, &mut value, old)
            && !withdrawn
        {
            continue;
        }
        upsert(db, events, value);
        changed = true;
    }
    if changed {
        insert(db, events, dev);
    }
}

#[async_trait]
impl LiveStore for MemoryStore {
    async fn read_values(
        &self,
        tracks: &[String],
        keys: Option<&[ValueKey]>,
        prefix: Option<&str>,
        public_only: bool,
    ) -> Result<Vec<LiveValue>> {
        let data = self.0.read().await;
        let matches = |v: &&LiveValue| {
            (!public_only || v.data.is_public)
                && tracks.contains(&v.track)
                && prefix.is_none_or(|p| v.data.key.starts_with(p))
        };
        Ok(match keys {
            Some(keys) => keys
                .iter()
                .filter_map(|k| data.live.values.get(&(k.track.clone(), k.key.clone())))
                .filter(matches)
                .cloned()
                .collect(),
            None => data.live.values.values().filter(matches).cloned().collect(),
        })
    }

    async fn history(&self, key: &ValueKey, limit: i64) -> Result<Vec<ValueHistory>> {
        let data = self.0.read().await;
        let pair = (key.track.clone(), key.key.clone());
        if !data
            .live
            .values
            .get(&pair)
            .is_some_and(|v| v.data.is_public)
        {
            return Ok(vec![]);
        }
        Ok(data
            .live
            .history
            .get(&pair)
            .into_iter()
            .flatten()
            .rev()
            .filter(|(public, _)| *public)
            .take(limit as usize)
            .map(|(_, v)| v.clone())
            .collect())
    }

    async fn read_developments(
        &self,
        tracks: &[String],
        after: Option<i64>,
        limit: i64,
        public_only: bool,
    ) -> Result<Vec<Development>> {
        let data = self.0.read().await;
        let matches =
            |v: &&Development| (!public_only || v.data.is_public) && tracks.contains(&v.track);
        Ok(match after {
            Some(seq) => data
                .live
                .developments
                .range((std::ops::Bound::Excluded(seq), std::ops::Bound::Unbounded))
                .map(|(_, v)| v)
                .filter(matches)
                .take(limit as usize)
                .cloned()
                .collect(),
            None => data
                .live
                .developments
                .values()
                .rev()
                .filter(matches)
                .take(limit as usize)
                .cloned()
                .collect(),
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
        let mut data = self.0.write().await;
        data.check_credential(actor)?;
        if let Some(id) = actor.token_id {
            data.tokens[id].check_scope(track, None)?;
        }
        let db = &mut data.live;
        if values.iter().any(|v| {
            v.track != track
                || db
                    .values
                    .get(&(v.track.clone(), v.data.key.clone()))
                    .is_some_and(|old| v.source_origin != old.source_origin)
        }) || developments.iter().any(|d| {
            d.track != track
                || db
                    .development_ids
                    .get(&(d.source_origin.clone(), d.data.id.clone()))
                    .is_some_and(|seq| db.developments[seq].track != track)
        }) {
            return Err(StoreError::Conflict);
        }
        let mut result = LiveWrite {
            upserted: 0,
            developments: vec![],
        };
        for mut value in values {
            value.normalize_timestamps();
            let key = (value.track.clone(), value.data.key.clone());
            if let Some(old) = db.values.get_mut(&key) {
                match value.classify_update(old) {
                    ValueAction::Skip => continue,
                    ValueAction::RefreshObservation => {
                        old.data.as_of = value.data.as_of;
                        old.observed_at = value.observed_at;
                        if value.data.is_public {
                            let _ = self.3.send(LiveEvent::Value {
                                track: key.0,
                                key: key.1,
                            });
                        }
                        continue;
                    }
                    ValueAction::Store => {}
                }
            }
            upsert(db, &self.3, value);
            result.upserted += 1;
        }
        if !emit_if_values_changed || result.upserted > 0 {
            for development in developments {
                result.developments.push(insert(db, &self.3, development));
            }
        }
        Ok(result)
    }

    async fn subscribe(&self) -> Result<broadcast::Receiver<LiveEvent>> {
        Ok(self.3.subscribe())
    }

    async fn project_publications(&self, track: &TrackConfig, origin: &str) -> Result<()> {
        let mut data = self.0.write().await;
        project(&mut data, &self.3, track, origin, false);
        Ok(())
    }

    async fn ship_state(&self, id: &str) -> Result<ShipState> {
        Ok(self
            .0
            .read()
            .await
            .live
            .ships
            .get(id)
            .cloned()
            .unwrap_or_else(|| ShipState {
                target_id: id.into(),
                ..Default::default()
            }))
    }

    async fn save_ship_state(&self, mut state: ShipState) -> Result<()> {
        let mut data = self.0.write().await;
        if data.live.ships.get(&state.target_id).is_none_or(|old| {
            old.state_version == state.state_version && old.last_acked_seq <= state.last_acked_seq
        }) {
            state.state_version += 1;
            data.live.ships.insert(state.target_id.clone(), state);
        }
        Ok(())
    }
}
