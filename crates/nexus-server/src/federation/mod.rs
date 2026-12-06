use crate::{
    db::LiveStore,
    live::{Ingest, IngestReceipt, LiveValue, ShipState, ValueKey, valid_value},
};
use anyhow::{Context, Result, ensure};
use chrono::{TimeDelta, Utc};
use nexus_core::{config::ShipTarget, sha256};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, time::Duration};
use tokio::io::AsyncReadExt;

pub fn client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .build()?)
}

/// One full poll bounded by the development high-water mark at the start of the run.
pub async fn ship_once(
    store: &dyn LiveStore,
    client: &reqwest::Client,
    local_origin: &str,
    target: &ShipTarget,
    force: bool,
) -> Result<()> {
    let remote = nexus_core::endpoint(&target.remote_url, true)?;
    ensure!(
        remote.origin().ascii_serialization() != local_origin,
        "ship target points to this instance"
    );
    let mut tracks = target.tracks.clone();
    tracks.sort();
    tracks.dedup();
    let mapping: Vec<_> = tracks
        .iter()
        .map(|track| (track, target.remote_track(track)))
        .collect();
    let fingerprint = sha256(&serde_json::to_vec(&(
        "ship-route-v1",
        local_origin,
        remote.as_str().trim_end_matches('/'),
        mapping,
        target.include_live_values,
        target.include_developments,
        target.target_track.is_some() && target.tracks.len() > 1,
    ))?);
    ensure!(
        store.claim_ship_route(&target.id, &fingerprint).await?,
        "ship target routing changed; use a new target ID"
    );
    let mut state = store.ship_state(&target.id).await?;
    if !force && state.next_attempt_at.is_some_and(|at| at > Utc::now()) {
        return Ok(());
    }
    let result = ship(store, client, local_origin, target, &mut state).await;
    state.next_attempt_at = None;
    state.last_error = None;
    if let Err(error) = &result {
        state.consecutive_failures = state.consecutive_failures.saturating_add(1);
        let exponent = state.consecutive_failures.saturating_sub(1).min(10) as u32;
        let backoff = target
            .poll_interval_secs
            .saturating_mul(1 << exponent)
            .min(target.poll_interval_secs.max(3600));
        state.next_attempt_at = Some(Utc::now() + TimeDelta::seconds(backoff as i64));
        state.last_error = Some(error.to_string());
    } else {
        state.consecutive_failures = 0;
    }
    store.save_ship_state(state).await?;
    result
}

async fn ship(
    store: &dyn LiveStore,
    client: &reqwest::Client,
    local_origin: &str,
    target: &ShipTarget,
    state: &mut ShipState,
) -> Result<()> {
    let remote = nexus_core::endpoint(&target.remote_url, true)?;
    let remote_origin = remote.origin().ascii_serialization();
    ensure!(
        remote_origin != local_origin,
        "ship target points to this instance"
    );
    let url = format!(
        "{}/api/v1/federation/ingest",
        remote.as_str().trim_end_matches('/')
    );
    let limit = target.max_batch_size as i64;
    let mut token = None;
    let request = |target_track: String| Ingest {
        source_origin: local_origin.into(),
        target_track,
        values: vec![],
        developments: vec![],
    };

    let values_result: Result<()> = async {
        if !target.include_live_values {
            return Ok(());
        }
        for send_values in [false, true] {
            let mut digest = Sha256::new();
            let mut cursor = None;
            loop {
                let Some(values) = read_values_page(store, local_origin, target, &mut cursor, &mut digest).await? else {
                    break;
                };
                if !send_values {
                    continue;
                }
            let mut groups = BTreeMap::<_, Vec<_>>::new();
            for value in values {
                groups.entry(value.track.clone()).or_default().push(value);
            }
            for (track, values) in groups {
                let mut batch = request(track);
                let bytes_budget = batch_bytes_budget(&batch)?;
                let mut size = 0;
                let mut nodes = 0;
                for value in values {
                    if !valid_value(&value.data) {
                        tracing::warn!(
                            target = %target.id, track = %batch.target_track, key = %value.data.key,
                            "skipping ship value that fails ingest validation"
                        );
                        continue;
                    }
                    let (bytes, item_nodes, item_depth) = record_cost(&value)?;
                    if bytes > bytes_budget
                        || item_nodes > RECORD_NODES
                        || item_depth > RECORD_DEPTH
                    {
                        tracing::warn!(
                            target = %target.id,
                            track = %value.track,
                            key = %value.data.key,
                            bytes,
                            nodes = item_nodes,
                            depth = item_depth,
                            "skipping oversized live value that cannot fit in a federation ingest batch"
                        );
                        continue;
                    }
                    if !batch.values.is_empty()
                        && (batch.values.len() >= target.max_batch_size
                            || size + 2 + bytes > bytes_budget
                            || nodes + item_nodes > RECORD_NODES)
                    {
                        send(client, &url, target, &mut token, &batch).await?;
                        state.last_shipped_at = Some(Utc::now());
                        batch.values.clear();
                        size = 0;
                        nodes = 0;
                    }
                    size += bytes + if batch.values.is_empty() { 0 } else { 2 };
                    nodes += item_nodes;
                    batch.values.push(value);
                }
                if !batch.values.is_empty() {
                    send(client, &url, target, &mut token, &batch).await?;
                    state.last_shipped_at = Some(Utc::now());
                }
            }
            }
            let digest = hex::encode(digest.finalize());
            if send_values {
                state.last_values_digest = Some(digest);
            } else if state.last_values_digest.as_deref() == Some(&digest) {
                break;
            }
        }
        Ok(())
    }.await;

    if target.include_developments {
        let high_water = store
            .developments(&target.tracks, None, 1)
            .await?
            .first()
            .map_or(state.last_acked_seq, |d| d.seq);
        while state.last_acked_seq < high_water {
            let rows = store
                .developments(
                    &target.tracks,
                    Some(state.last_acked_seq),
                    limit.min(i64::from(SHIP_SCAN_PAGE)),
                )
                .await?;
            let mut rows = rows
                .into_iter()
                .take_while(|d| d.seq <= high_water)
                .peekable();
            if rows.peek().is_none() {
                break;
            }
            while let Some(mut item) = rows.next() {
                if item.hop_count != 0
                    || item.source_origin != local_origin
                    || item.source_origin == remote_origin
                {
                    state.last_acked_seq = item.seq;
                    continue;
                }
                if !crate::live::rss_date_supported(item.data.occurred_at) {
                    tracing::warn!(target = %target.id, seq = item.seq, id = %item.data.id,
                        "skipping development with an unsupported date");
                    state.last_acked_seq = item.seq;
                    continue;
                }
                let mut batch = request(target.remote_track(&item.track));
                let bytes_budget = batch_bytes_budget(&batch)?;
                let mut size = 0;
                let mut nodes = 0;
                loop {
                    item.track.clone_from(&batch.target_track);
                    item.hop_count = item
                        .hop_count
                        .checked_add(1)
                        .context("development hop count overflow")?;
                    let (bytes, item_nodes, item_depth) = record_cost(&item)?;
                    if bytes > bytes_budget
                        || item_nodes > RECORD_NODES
                        || item_depth > RECORD_DEPTH
                    {
                        tracing::warn!(
                            target = %target.id,
                            seq = item.seq,
                            id = %item.data.id,
                            bytes,
                            nodes = item_nodes,
                            depth = item_depth,
                            "skipping oversized development that cannot fit in a federation ingest batch"
                        );
                        if batch.developments.is_empty() {
                            state.last_acked_seq = item.seq;
                        }
                        break;
                    }
                    size += bytes + if batch.developments.is_empty() { 0 } else { 2 };
                    nodes += item_nodes;
                    batch.developments.push(item);
                    let Some(next) = rows.peek() else { break };
                    if target.remote_track(&next.track) != batch.target_track
                        || next.hop_count != 0
                        || next.source_origin != local_origin
                        || next.source_origin == remote_origin
                        || !crate::live::rss_date_supported(next.data.occurred_at)
                        || batch.developments.len() >= target.max_batch_size
                    {
                        break;
                    }
                    let (next_bytes, next_nodes, next_depth) = record_cost(next)?;
                    // Track IDs are ASCII keys, and rewriting hop 0 to 1 costs no extra bytes.
                    let mapped_bytes = next_bytes - next.track.len() + batch.target_track.len();
                    if next_depth > RECORD_DEPTH
                        || next_bytes > crate::live::LIVE_JSON_BYTES
                        || size + 2 + mapped_bytes > bytes_budget
                        || nodes + next_nodes > RECORD_NODES
                    {
                        break;
                    }
                    item = rows.next().expect("peeked record");
                }
                if !batch.developments.is_empty() {
                    let ack = send(client, &url, target, &mut token, &batch).await?;
                    state.last_acked_seq = ack.highest_remote_seq;
                    state.last_shipped_at = Some(Utc::now());
                }
            }
        }
    }
    values_result
}

const SHIP_SCAN_PAGE: u16 = 3;

async fn read_values_page(
    store: &dyn LiveStore,
    local_origin: &str,
    target: &ShipTarget,
    cursor: &mut Option<ValueKey>,
    digest: &mut Sha256,
) -> Result<Option<Vec<LiveValue>>> {
    let mut values = store
        .values_page(&target.tracks, None, cursor.as_ref(), SHIP_SCAN_PAGE)
        .await?;
    let Some(last) = values.last() else {
        return Ok(None);
    };
    *cursor = Some(ValueKey {
        track: last.track.clone(),
        key: last.data.key.clone(),
    });
    // Do not re-export imported records to peers with max_hops=1.
    values.retain(|v| v.hop_count == 0 && v.source_origin == local_origin);
    for value in &mut values {
        if target.target_track.is_some() && target.tracks.len() > 1 {
            value.data.key = format!("{}.{}", value.track, value.data.key);
        }
        value.track = target.remote_track(&value.track);
        value.hop_count = 1;
        serde_json::to_writer(&mut *digest, &value)?;
        digest.update(b"\n");
    }
    Ok(Some(values))
}

// Reserve nodes for the fixed envelope, and depth for the object and record array.
const RECORD_NODES: usize = nexus_core::json::MAX_JSON_NODES - 64;
const RECORD_DEPTH: usize = nexus_core::json::MAX_JSON_DEPTH - 2;

fn json_shape(value: &serde_json::Value) -> (usize, usize) {
    match value {
        serde_json::Value::Array(items) => {
            let mut nodes = 1usize;
            let mut depth = 1usize;
            for item in items {
                let (n, d) = json_shape(item);
                nodes += n;
                depth = depth.max(1 + d);
            }
            (nodes, depth)
        }
        serde_json::Value::Object(map) => {
            let mut nodes = 1usize;
            let mut depth = 1usize;
            for v in map.values() {
                let (n, d) = json_shape(v);
                nodes += 1 + n;
                depth = depth.max(1 + d);
            }
            (nodes, depth)
        }
        _ => (1, 1),
    }
}

fn batch_bytes_budget(batch: &Ingest) -> Result<usize> {
    let envelope = serde_json::to_value(batch)?;
    crate::live::normalized_json_bytes(&envelope)
        .map(|bytes| crate::live::LIVE_JSON_BYTES - bytes)
        .context("invalid shipping envelope")
}

fn record_cost<T: serde::Serialize>(record: &T) -> Result<(usize, usize, usize)> {
    let value = serde_json::to_value(record)?;
    let bytes =
        crate::live::normalized_json_bytes(&value).unwrap_or(crate::live::LIVE_JSON_BYTES + 1);
    let (nodes, depth) = json_shape(&value);
    Ok((bytes, nodes, depth))
}

async fn send(
    client: &reqwest::Client,
    url: &str,
    target: &ShipTarget,
    token: &mut Option<String>,
    request: &Ingest,
) -> Result<IngestReceipt> {
    let body = serde_json::to_vec(request)?;
    ensure!(
        body.len() <= crate::live::LIVE_JSON_BYTES,
        "shipping record exceeds the receiver body limit"
    );
    if token.is_none() {
        const TOKEN_LIMIT: usize = 16 * 1024;
        let file = tokio::fs::File::open(&target.token_file)
            .await
            .context("could not read shipping token file")?;
        let mut secret = String::new();
        file.take((TOKEN_LIMIT + 3) as u64)
            .read_to_string(&mut secret)
            .await
            .context("could not read shipping token file")?;
        ensure!(
            secret.len() <= TOKEN_LIMIT + 2,
            "shipping token file is too large"
        );
        let secret = secret.trim();
        ensure!(
            !secret.is_empty()
                && secret.len() <= TOKEN_LIMIT
                && secret.bytes().all(|b| b.is_ascii_graphic()),
            "invalid shipping token"
        );
        *token = Some(secret.to_owned());
    }
    let mut response = client
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .bearer_auth(token.as_deref().expect("shipping token loaded"))
        .body(body)
        .send()
        .await
        .context("shipping request failed")?;
    ensure!(
        response.status().is_success(),
        "shipping rejected: HTTP {}",
        response.status()
    );
    let mut receipt = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .context("could not read shipping receipt")?
    {
        ensure!(
            receipt.len() + chunk.len() <= 4096,
            "shipping receipt is too large"
        );
        receipt.extend_from_slice(&chunk);
    }
    let receipt: IngestReceipt =
        serde_json::from_slice(&receipt).context("invalid shipping receipt")?;
    ensure!(
        receipt
            .accepted_values
            .checked_add(receipt.unchanged_values)
            == Some(request.values.len())
            && receipt
                .accepted_developments
                .checked_add(receipt.duplicate_developments)
                == Some(request.developments.len())
            && receipt.highest_remote_seq == request.developments.last().map_or(0, |d| d.seq),
        "shipping acknowledgement does not cover the request"
    );
    Ok(receipt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::MemoryStore;
    use serde_json::json;

    #[tokio::test]
    async fn route_claim_resets_legacy_state_and_rejects_changes() {
        let store = MemoryStore::default();
        let mut legacy = store.ship_state("peer").await.unwrap();
        legacy.last_acked_seq = 42;
        legacy.last_values_digest = Some("old".into());
        store.save_ship_state(legacy.clone()).await.unwrap();
        let client = client().unwrap();
        let mut target: ShipTarget = serde_json::from_value(json!({
            "id": "peer", "remote_url": "https://example.com", "token_file": "/unused",
            "tracks": ["b", "a"], "include_live_values": false, "include_developments": false
        }))
        .unwrap();
        ship_once(&store, &client, "https://local.example", &target, true)
            .await
            .unwrap();
        let state = store.ship_state("peer").await.unwrap();
        assert_eq!(state.last_acked_seq, 0);
        assert_eq!(state.last_values_digest, None);
        store.save_ship_state(legacy).await.unwrap();
        assert_eq!(store.ship_state("peer").await.unwrap().last_acked_seq, 0);
        target.tracks.reverse();
        ship_once(&store, &client, "https://local.example", &target, true)
            .await
            .unwrap();
        target.remote_url = "https://other.example".into();
        assert!(
            ship_once(&store, &client, "https://local.example", &target, true)
                .await
                .unwrap_err()
                .to_string()
                .contains("new target ID")
        );
    }

    #[tokio::test]
    async fn competing_routes_cannot_both_claim_an_id() {
        let store = MemoryStore::default();
        let (a, b) = tokio::join!(
            store.claim_ship_route("peer", "a"),
            store.claim_ship_route("peer", "b")
        );
        assert_ne!(a.unwrap(), b.unwrap());
    }

    #[test]
    fn record_depth_matches_ingest_parser_limit() {
        let wrap = |levels: usize| {
            let mut v = json!(1);
            for _ in 0..levels {
                v = json!([v]);
            }
            json!({"payload": v})
        };
        let fits = wrap(60);
        assert_eq!(json_shape(&fits).1, RECORD_DEPTH);
        let envelope_fits = serde_json::to_vec(&json!({"developments": [fits]})).unwrap();
        assert!(nexus_core::parse_json(&envelope_fits).is_ok());

        let too_deep = wrap(61);
        assert!(json_shape(&too_deep).1 > RECORD_DEPTH);
        let envelope_deep = serde_json::to_vec(&json!({"developments": [too_deep]})).unwrap();
        assert!(nexus_core::parse_json(&envelope_deep).is_err());
    }
}
