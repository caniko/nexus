use super::{Credential, Result};
use crate::live::{Development, LiveEvent, LiveValue, ShipState, ValueHistory, ValueKey};
use async_trait::async_trait;
use nexus_core::TrackConfig;
use tokio::sync::broadcast;

pub struct LiveWrite {
    pub upserted: usize,
    pub developments: Vec<(i64, bool)>,
}

#[async_trait]
pub trait LiveStore: Send + Sync {
    async fn values(
        &self,
        tracks: &[String],
        keys: Option<&[ValueKey]>,
        prefix: Option<&str>,
    ) -> Result<Vec<LiveValue>> {
        self.read_values(tracks, keys, prefix, true).await
    }

    async fn read_values(
        &self,
        tracks: &[String],
        keys: Option<&[ValueKey]>,
        prefix: Option<&str>,
        public_only: bool,
    ) -> Result<Vec<LiveValue>>;

    async fn values_page(
        &self,
        tracks: &[String],
        prefix: Option<&str>,
        after: Option<&ValueKey>,
        limit: u16,
    ) -> Result<Vec<LiveValue>>;

    async fn history(&self, key: &ValueKey, limit: i64) -> Result<Vec<ValueHistory>>;

    /// With a cursor, read forward; without one, read the newest records first.
    async fn developments(
        &self,
        tracks: &[String],
        after: Option<i64>,
        limit: i64,
    ) -> Result<Vec<Development>> {
        self.read_developments(tracks, after, limit, true).await
    }

    async fn read_developments(
        &self,
        tracks: &[String],
        after: Option<i64>,
        limit: i64,
        public_only: bool,
    ) -> Result<Vec<Development>>;

    async fn write(
        &self,
        track: &str,
        actor: Credential<'_>,
        values: Vec<LiveValue>,
        developments: Vec<Development>,
        emit_if_values_changed: bool,
    ) -> Result<LiveWrite>;

    async fn subscribe(&self) -> Result<broadcast::Receiver<LiveEvent>>;

    async fn project_publications(&self, track: &TrackConfig, origin: &str) -> Result<()>;

    async fn ship_state(&self, id: &str) -> Result<ShipState>;
    /// Atomically bind an ID to a route, resetting any unbound legacy state.
    async fn claim_ship_route(&self, id: &str, fingerprint: &str) -> Result<bool>;
    async fn save_ship_state(&self, state: ShipState) -> Result<()>;
}
