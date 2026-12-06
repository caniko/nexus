mod nats;
mod sinks;

pub use sinks::HighlightsSinkConfig;

use crate::db::NexusStore;
use anyhow::Result;
use axum::{body::Bytes, http::HeaderValue};
use nexus_core::{HIGHLIGHTS_SCHEMA_VERSION, HighlightsSnapshot, NexusConfig, sha256};
use sinks::{HighlightsSinks, SinkDispatch};
use std::sync::{
    Arc, OnceLock, RwLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::Duration;
use tokio::sync::{Mutex, watch};

const RETRY_INITIAL: Duration = Duration::from_millis(250);
const RETRY_MAX: Duration = Duration::from_secs(30);
const PROJECTION_TIMEOUT: Duration = Duration::from_secs(10);

pub async fn clear_best_effort_sinks(config: HighlightsSinkConfig) {
    HighlightsSinks::best_effort(config)
        .clear_fail_closed()
        .await;
}

pub(crate) struct CachedHighlights {
    pub snapshot: HighlightsSnapshot,
    pub json: Bytes,
    pub bin: Bytes,
    pub etag_json: HeaderValue,
    pub etag_bin: HeaderValue,
}

type HighlightsSubscription = (
    watch::Receiver<(Arc<CachedHighlights>, u64)>,
    watch::Receiver<u64>,
);

impl CachedHighlights {
    fn new(snapshot: HighlightsSnapshot) -> Result<Self> {
        fn etag(body: &[u8]) -> HeaderValue {
            HeaderValue::from_str(&format!("\"{}\"", sha256(body))).expect("hex is a valid header")
        }
        let json = Bytes::from(snapshot.to_json_bytes()?);
        let bin = Bytes::from(snapshot.to_postcard_bytes()?);
        Ok(Self {
            snapshot,
            etag_json: etag(&json),
            etag_bin: etag(&bin),
            json,
            bin,
        })
    }

    fn empty() -> Result<Self> {
        Self::new(HighlightsSnapshot {
            schema_version: HIGHLIGHTS_SCHEMA_VERSION,
            generated_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            portfolio: Default::default(),
            tracks: Default::default(),
            recent: Vec::new(),
        })
    }
}

pub struct HighlightsCache {
    current: RwLock<Arc<CachedHighlights>>,
    initialized: AtomicBool,
    retry_scheduled: AtomicBool,
    listener_disconnected: AtomicBool,
    listener_confirmed: watch::Sender<Option<bool>>,
    active_watcher: AtomicU64,
    epoch: AtomicU64,
    epoch_tx: watch::Sender<u64>,
    empty_dispatched: AtomicBool,
    refresh_guard: Mutex<()>,
    projection_timeout: Duration,
    tx: watch::Sender<(Arc<CachedHighlights>, u64)>,
    sinks: HighlightsSinks,
    sinks_disarmed_owner: AtomicU64,
    sinks_draining: AtomicBool,
    dispatch: OnceLock<SinkDispatch>,
}

impl Default for HighlightsCache {
    fn default() -> Self {
        Self::new(HighlightsSinks::default())
    }
}

impl HighlightsCache {
    pub fn configured(config: HighlightsSinkConfig) -> Result<Self> {
        Ok(Self::new(HighlightsSinks::new(config)?))
    }

    #[doc(hidden)]
    pub fn with_projection_timeout(mut self, timeout: Duration) -> Self {
        self.projection_timeout = timeout;
        self
    }

    fn new(sinks: HighlightsSinks) -> Self {
        let empty = Arc::new(CachedHighlights::empty().expect("empty snapshot"));
        Self {
            current: RwLock::new(Arc::clone(&empty)),
            initialized: AtomicBool::new(false),
            retry_scheduled: AtomicBool::new(false),
            listener_disconnected: AtomicBool::new(false),
            listener_confirmed: watch::channel(None).0,
            active_watcher: AtomicU64::new(0),
            epoch: AtomicU64::new(0),
            epoch_tx: watch::channel(0).0,
            empty_dispatched: AtomicBool::new(false),
            refresh_guard: Mutex::new(()),
            projection_timeout: PROJECTION_TIMEOUT,
            tx: watch::channel((empty, 0)).0,
            sinks,
            sinks_disarmed_owner: AtomicU64::new(0),
            sinks_draining: AtomicBool::new(false),
            dispatch: OnceLock::new(),
        }
    }

    pub(crate) fn is_owner(&self, owner: u64) -> bool {
        self.active_watcher.load(Ordering::Acquire) == owner
    }

    fn check_owner(&self, owner: u64) -> Result<()> {
        anyhow::ensure!(self.is_owner(owner), "public highlights refresh superseded");
        Ok(())
    }

    fn initialized(&self, owner: u64) -> Option<Arc<CachedHighlights>> {
        let current = self.current.read().expect("highlights read lock");
        (self.is_owner(owner) && self.initialized.load(Ordering::Relaxed))
            .then(|| Arc::clone(&current))
    }

    pub(crate) fn subscribe(&self, owner: u64) -> Option<HighlightsSubscription> {
        let _current = self.current.read().expect("highlights read lock");
        self.is_owner(owner)
            .then(|| (self.tx.subscribe(), self.epoch_tx.subscribe()))
    }

    pub(crate) async fn get_or_init(
        self: &Arc<Self>,
        owner: u64,
        store: &Arc<dyn NexusStore>,
        config: &Arc<NexusConfig>,
    ) -> Result<Arc<CachedHighlights>> {
        self.check_owner(owner)?;
        if let Some(current) = self.initialized(owner) {
            return Ok(current);
        }
        self.wait_listener_confirmed(owner).await?;
        self.check_retry(owner)?;
        let _guard = self.refresh_guard.lock().await;
        if let Some(current) = self.initialized(owner) {
            return Ok(current);
        }
        self.check_retry(owner)?;
        self.refresh_locked(owner, store, config, true).await
    }

    fn check_retry(&self, owner: u64) -> Result<()> {
        let _current = self.current.read().expect("highlights read lock");
        self.check_owner(owner)?;
        self.check_listener()?;
        anyhow::ensure!(
            !self.retry_scheduled.load(Ordering::Acquire),
            "public highlights refresh pending"
        );
        Ok(())
    }

    fn check_listener(&self) -> Result<()> {
        anyhow::ensure!(
            !self.listener_disconnected.load(Ordering::Acquire),
            "public highlights listener disconnected"
        );
        anyhow::ensure!(
            self.is_listener_confirmed(),
            "public highlights listener not confirmed"
        );
        Ok(())
    }

    pub(crate) fn disarm_owned_sinks(&self, owner: u64) -> Result<()> {
        let _current = self.current.read().expect("highlights read lock");
        self.check_owner(owner)?;
        self.sinks_disarmed_owner.store(owner, Ordering::Release);
        Ok(())
    }

    pub(crate) fn arm_sinks(&self, owner: u64) -> Result<()> {
        let current = self.current.read().expect("highlights read lock");
        self.check_owner(owner)?;
        self.check_listener()?;
        // A disconnect followed by a reconnect can still have invalidated the projection.
        anyhow::ensure!(
            self.initialized.load(Ordering::Relaxed),
            "public highlights no longer initialized"
        );
        self.sinks_disarmed_owner.store(0, Ordering::Release);
        self.dispatch_current(Arc::clone(&current));
        Ok(())
    }

    /// Startup failure cleanup, after the attempted App has been dropped.
    pub async fn clear_sinks_fail_closed(&self) {
        self.sinks.clear_fail_closed().await;
    }

    pub async fn drain_sinks(&self, owner: u64, timeout: Duration) {
        if !self.is_owner(owner) {
            return;
        }
        let drain = async {
            if let Some(dispatch) = self.dispatch.get() {
                dispatch.drain(timeout).await;
            }
        };
        let mut drain = std::pin::pin!(drain);
        let started = std::future::poll_fn(|cx| {
            let mut current = self.current.write().expect("highlights write lock");
            if !self.is_owner(owner) || self.sinks_draining.swap(true, Ordering::Relaxed) {
                return std::task::Poll::Ready(false);
            }
            self.reset_watcher(&mut current);
            // Only the join can suspend: signal shutdown while ownership is locked.
            std::task::Poll::Ready(std::future::Future::poll(drain.as_mut(), cx).is_pending())
        })
        .await;
        if started {
            drain.await;
        }
    }

    pub(crate) fn claim_owner(&self) -> Result<u64> {
        let mut current = self.current.write().expect("highlights write lock");
        anyhow::ensure!(
            !self.sinks_draining.load(Ordering::Acquire),
            "highlights cache is draining or drained"
        );
        if let Some(dispatch) = self.dispatch.get() {
            dispatch.clear_pending();
        }
        Ok(self.reset_watcher(&mut current))
    }

    pub(crate) fn clear_watcher(&self, watcher_id: u64) {
        let mut current = self.current.write().expect("highlights write lock");
        if self.is_owner(watcher_id) {
            if let Some(dispatch) = self.dispatch.get() {
                dispatch.clear_pending();
            }
            self.reset_watcher(&mut current);
        }
    }

    fn reset_watcher(&self, current: &mut Arc<CachedHighlights>) -> u64 {
        let watcher_id = self.active_watcher.fetch_add(1, Ordering::AcqRel) + 1;
        let next_epoch = self.epoch.fetch_add(1, Ordering::AcqRel) + 1;
        self.listener_confirmed.send_replace(None);
        self.listener_disconnected.store(false, Ordering::Release);
        self.retry_scheduled.store(false, Ordering::Release);
        self.empty_dispatched.store(false, Ordering::Release);
        self.sinks_disarmed_owner.store(0, Ordering::Release);
        self.initialized.store(false, Ordering::Relaxed);
        *current = Arc::new(CachedHighlights::empty().expect("empty snapshot"));
        self.tx.send_replace((Arc::clone(current), next_epoch));
        self.epoch_tx.send_replace(next_epoch);
        watcher_id
    }

    pub(crate) fn fail_closed_disconnected(&self, watcher_id: u64) {
        let empty = {
            let mut current = self.current.write().expect("highlights write lock");
            if !self.is_owner(watcher_id) {
                return;
            }
            let next_epoch = self.epoch.fetch_add(1, Ordering::AcqRel) + 1;
            self.listener_disconnected.store(true, Ordering::Release);
            self.epoch_tx.send_replace(next_epoch);
            let empty = if self.is_listener_confirmed() {
                self.install_empty(&mut current)
            } else {
                None
            };
            if empty.is_none() {
                self.tx.send_replace((Arc::clone(&current), next_epoch));
            }
            self.listener_confirmed.send_replace(Some(false));
            empty
        };
        if let Some(empty) = empty {
            self.dispatch(watcher_id, empty);
        }
    }

    pub(crate) fn mark_listener_connected(&self, watcher_id: u64) -> bool {
        let _current = self.current.write().expect("highlights write lock");
        if !self.is_owner(watcher_id) {
            return false;
        }
        self.listener_disconnected.store(false, Ordering::Release);
        self.listener_confirmed.send_replace(Some(true));
        true
    }

    fn is_listener_confirmed(&self) -> bool {
        *self.listener_confirmed.borrow() == Some(true)
    }

    pub(crate) fn is_listener_connected(&self, owner: u64) -> bool {
        let _current = self.current.read().expect("highlights read lock");
        self.is_owner(owner) && self.check_listener().is_ok()
    }

    pub async fn wait_listener_confirmed(&self, owner: u64) -> Result<()> {
        let mut epoch = self.epoch_tx.subscribe();
        let mut listener = self.listener_confirmed.subscribe();
        self.check_owner(owner)?;
        let confirmed = tokio::select! {
            biased;
            _ = epoch.wait_for(|_| !self.is_owner(owner)) => {
                anyhow::bail!("public highlights refresh superseded");
            }
            result = tokio::time::timeout(self.projection_timeout, listener.wait_for(Option::is_some)) => {
                match result {
                    Ok(Ok(confirmed)) => *confirmed == Some(true),
                    _ => anyhow::bail!("timed out waiting for public highlights listener subscription"),
                }
            }
        };
        let _current = self.current.read().expect("highlights read lock");
        self.check_owner(owner)?;
        anyhow::ensure!(confirmed, "public highlights listener disconnected");
        Ok(())
    }

    pub(crate) async fn refresh(
        self: &Arc<Self>,
        watcher_id: u64,
        store: &Arc<dyn NexusStore>,
        config: &Arc<NexusConfig>,
        retry_on_failure: bool,
    ) -> Result<()> {
        self.wait_listener_confirmed(watcher_id).await?;
        let _guard = self.refresh_guard.lock().await;
        self.refresh_locked(watcher_id, store, config, retry_on_failure)
            .await?;
        Ok(())
    }

    fn schedule_retry(
        self: &Arc<Self>,
        watcher_id: u64,
        store: &Arc<dyn NexusStore>,
        config: &Arc<NexusConfig>,
    ) {
        if self.retry_scheduled.swap(true, Ordering::Release) {
            return;
        }
        let weak = Arc::downgrade(self);
        let store = Arc::clone(store);
        let config = Arc::clone(config);
        tokio::spawn(async move {
            let mut delay = RETRY_INITIAL;
            loop {
                tokio::time::sleep(delay).await;
                let Some(cache) = weak.upgrade() else { return };
                let _guard = cache.refresh_guard.lock().await;
                if cache.should_retry(watcher_id) {
                    let result = cache
                        .refresh_locked(watcher_id, &store, &config, true)
                        .await;
                    if let Err(error) = result
                        && cache.should_retry(watcher_id)
                    {
                        tracing::warn!(%error, "public highlights refresh retry failed");
                        delay = (delay * 2).min(RETRY_MAX);
                        continue;
                    }
                }
                // Clear before unlocking so a subsequent failed refresh can schedule a retry.
                let _current = cache.current.read().expect("highlights read lock");
                if cache.is_owner(watcher_id) {
                    cache.retry_scheduled.store(false, Ordering::Release);
                }
                return;
            }
        });
    }

    fn should_retry(&self, owner: u64) -> bool {
        let _current = self.current.read().expect("highlights read lock");
        self.is_owner(owner)
            && self.check_listener().is_ok()
            && !self.initialized.load(Ordering::Relaxed)
    }

    async fn refresh_locked(
        self: &Arc<Self>,
        watcher_id: u64,
        store: &Arc<dyn NexusStore>,
        config: &Arc<NexusConfig>,
        retry_on_failure: bool,
    ) -> Result<Arc<CachedHighlights>> {
        let superseded = || anyhow::anyhow!("public highlights refresh superseded");
        let (previous, initialized, start_epoch, mut epoch_rx) = {
            let current = self.current.read().expect("highlights read lock");
            self.check_owner(watcher_id)?;
            self.check_listener()?;
            (
                Arc::clone(&current),
                self.initialized.load(Ordering::Relaxed),
                self.epoch.load(Ordering::Acquire),
                self.epoch_tx.subscribe(),
            )
        };
        let projected = tokio::select! {
            biased;
            _ = epoch_rx.wait_for(|&epoch| epoch != start_epoch) => return Err(superseded()),
            projected = tokio::time::timeout(
                self.projection_timeout,
                store.public_highlights(
                    &config.tracks,
                    &config.site.public_origin,
                    self.projection_timeout,
                ),
            ) => projected,
        };
        let next = projected
            .map_err(|_| anyhow::anyhow!("public highlights projection timed out"))
            .and_then(|result| result.map_err(anyhow::Error::from))
            .and_then(|mut snapshot| {
                // Private feedback writes must not change validators or push frames.
                let generated_at = std::mem::replace(
                    &mut snapshot.generated_at,
                    previous.snapshot.generated_at.clone(),
                );
                if snapshot == previous.snapshot && initialized {
                    return Ok(None);
                }
                snapshot.generated_at = generated_at;
                CachedHighlights::new(snapshot).map(Some)
            });
        let (result, update) = {
            let mut current = self.current.write().expect("highlights write lock");
            if !self.is_owner(watcher_id)
                || self.epoch.load(Ordering::Acquire) != start_epoch
                || self.check_listener().is_err()
            {
                return Err(superseded());
            }
            match next {
                Ok(Some(cache)) => {
                    let cache = Arc::new(cache);
                    self.initialized.store(true, Ordering::Relaxed);
                    self.empty_dispatched.store(false, Ordering::Release);
                    self.install(&mut current, &cache);
                    (Ok(Arc::clone(&cache)), Some(cache))
                }
                Ok(None) => (Ok(previous), None),
                Err(error) if retry_on_failure => {
                    // A committed withdrawal may have caused this refresh. Don't keep serving stale data.
                    self.schedule_retry(watcher_id, store, config);
                    if self.initialized.load(Ordering::Relaxed)
                        || !self.empty_dispatched.load(Ordering::Acquire)
                    {
                        let next_epoch = self.epoch.fetch_add(1, Ordering::AcqRel) + 1;
                        self.epoch_tx.send_replace(next_epoch);
                    }
                    (Err(error), self.install_empty(&mut current))
                }
                Err(error) => (Err(error), None),
            }
        };
        if let Some(update) = update {
            self.dispatch(watcher_id, update);
        }
        result
    }

    fn install_empty(&self, current: &mut Arc<CachedHighlights>) -> Option<Arc<CachedHighlights>> {
        let was_initialized = self.initialized.swap(false, Ordering::Release);
        let already_empty = self.empty_dispatched.swap(true, Ordering::AcqRel);
        (was_initialized || !already_empty).then(|| {
            let empty = Arc::new(CachedHighlights::empty().expect("empty snapshot"));
            self.install(current, &empty);
            empty
        })
    }

    fn install(&self, current: &mut Arc<CachedHighlights>, cache: &Arc<CachedHighlights>) {
        *current = Arc::clone(cache);
        self.tx
            .send_replace((Arc::clone(cache), self.epoch.load(Ordering::Acquire)));
    }

    fn dispatch(&self, owner: u64, cache: Arc<CachedHighlights>) {
        // A disconnect or newer install may have won since the write lock was released.
        let current = self.current.read().expect("highlights read lock");
        if self.is_owner(owner)
            && self.sinks_disarmed_owner.load(Ordering::Acquire) != owner
            && Arc::ptr_eq(&current, &cache)
        {
            self.dispatch_current(cache);
        }
    }

    fn dispatch_current(&self, cache: Arc<CachedHighlights>) {
        if self.sinks.enabled() && !self.sinks_draining.load(Ordering::Relaxed) {
            self.dispatch
                .get_or_init(|| SinkDispatch::start(&self.sinks))
                .send(cache);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn subscription_coalesces_updates_and_disconnect_invalidates_epoch() {
        let cache = HighlightsCache::default();
        let owner = cache.claim_owner().unwrap();
        assert!(cache.mark_listener_connected(owner));
        let (mut updates, mut epoch) = cache.subscribe(owner).unwrap();
        let original_epoch = *epoch.borrow();
        {
            let mut current = cache.current.write().unwrap();
            for name in ["first", "withdrawn"] {
                let mut snapshot = CachedHighlights::empty().unwrap().snapshot;
                snapshot.generated_at = name.into();
                let next = Arc::new(CachedHighlights::new(snapshot).unwrap());
                cache.initialized.store(true, Ordering::Relaxed);
                cache.install(&mut current, &next);
            }
        }
        assert_eq!(
            updates.borrow_and_update().0.snapshot.generated_at,
            "withdrawn"
        );
        cache.fail_closed_disconnected(owner);
        epoch.changed().await.unwrap();
        let (latest, latest_epoch) = updates.borrow_and_update().clone();
        assert!(latest.snapshot.recent.is_empty());
        assert_ne!(latest_epoch, original_epoch);
        assert_eq!(latest_epoch, *epoch.borrow());
        assert!(!updates.has_changed().unwrap());
    }
}
