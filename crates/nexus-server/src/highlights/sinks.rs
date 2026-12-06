use super::{CachedHighlights, RETRY_INITIAL, RETRY_MAX, nats};
use anyhow::{Context, Result, ensure};
use hmac::{Hmac, Mac};
use percent_encoding::percent_decode_str;
use sha2::Sha256;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::{
    fs,
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{Mutex, watch},
    task::JoinHandle,
    time::Instant,
};
use url::{Position, Url};

#[derive(Clone, Default)]
pub struct HighlightsSinkConfig {
    pub directory: Option<PathBuf>,
    pub s3_url: Option<String>,
    pub s3_access_key_id: Option<String>,
    pub s3_secret_access_key: Option<String>,
    pub s3_region: Option<String>,
    pub nats_url: Option<String>,
}

#[derive(Default)]
pub(super) struct HighlightsSinks {
    directory: Option<PathBuf>,
    s3: Option<Arc<S3>>,
    nats: Option<Arc<nats::Client>>,
}

impl HighlightsSinks {
    pub fn new(config: HighlightsSinkConfig) -> Result<Self> {
        let s3 = Self::s3(&config)?;
        Ok(Self {
            directory: config.directory,
            s3,
            nats: config
                .nats_url
                .as_deref()
                .map(nats::Client::new)
                .transpose()?
                .map(Arc::new),
        })
    }

    pub(super) fn best_effort(config: HighlightsSinkConfig) -> Self {
        Self {
            s3: Self::s3(&config).ok().flatten(),
            directory: config.directory,
            nats: config
                .nats_url
                .as_deref()
                .and_then(|url| nats::Client::new(url).ok())
                .map(Arc::new),
        }
    }

    fn s3(config: &HighlightsSinkConfig) -> Result<Option<Arc<S3>>> {
        let credentials = match (&config.s3_access_key_id, &config.s3_secret_access_key) {
            (Some(id), Some(secret)) if !id.is_empty() && !secret.is_empty() => {
                ensure!(
                    !id.bytes().any(|b| b == b'/' || b.is_ascii_control()),
                    "invalid S3 access key ID"
                );
                ensure!(
                    !secret.bytes().any(|b| b.is_ascii_control()),
                    "invalid S3 secret access key"
                );
                Some((id.clone(), secret.clone()))
            }
            (None, None) => None,
            _ => anyhow::bail!("S3 signing requires both an access key ID and a secret key"),
        };
        ensure!(
            credentials.is_none() || config.s3_url.is_some(),
            "S3 credentials require a snapshot S3 URL"
        );
        let region = config.s3_region.as_deref().unwrap_or("us-east-1");
        ensure!(
            !region.is_empty()
                && region
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            "invalid S3 signing region"
        );
        config
            .s3_url
            .as_deref()
            .map(|base| -> Result<_> {
                let base = Url::parse(base).map_err(|_| anyhow::anyhow!("invalid snapshot S3 URL"))?;
                ensure!(
                    matches!(base.scheme(), "http" | "https")
                        && base.host().is_some()
                        && base.username().is_empty()
                        && base.password().is_none()
                        && base.query().is_none()
                        && base.fragment().is_none(),
                    "snapshot S3 URL must be an HTTP(S) base URL without credentials, query or fragment"
                );
                Ok(Arc::new(S3 {
                    base,
                    region: region.into(),
                    credentials,
                    http: reqwest::Client::builder()
                        .redirect(reqwest::redirect::Policy::none())
                        .timeout(Duration::from_secs(5))
                        .build()?,
                }))
            })
            .transpose()
    }

    pub fn enabled(&self) -> bool {
        self.directory.is_some() || self.s3.is_some() || self.nats.is_some()
    }

    pub async fn clear_fail_closed(&self) {
        let snapshot = match CachedHighlights::empty() {
            Ok(empty) => Arc::new(empty),
            Err(error) => {
                tracing::warn!(%error, "cannot encode empty public highlights");
                return;
            }
        };
        let directory_cancelled = Arc::new(AtomicBool::new(false));
        tokio::join!(
            clear_sink(
                "directory",
                Duration::from_secs(6),
                Some(&directory_cancelled),
                async {
                    if let Some(dir) = &self.directory {
                        let cancelled = Arc::clone(&directory_cancelled);
                        publish_directory(dir.clone(), Arc::clone(&snapshot), move || {
                            cancelled.load(Ordering::Acquire)
                        })
                        .await?;
                    }
                    Ok(())
                },
            ),
            clear_sink("s3", Duration::from_secs(6), None, async {
                if let Some(s3) = &self.s3 {
                    s3.publish(&snapshot, &|| false).await?;
                }
                Ok(())
            }),
            // NATS publishes both keys sequentially, with a five-second budget each.
            clear_sink("nats", Duration::from_secs(11), None, async {
                if let Some(nats) = &self.nats {
                    publish_nats(nats, &snapshot, &|| false).await?;
                }
                Ok(())
            }),
        );
    }
}

async fn clear_sink(
    sink: &'static str,
    timeout: Duration,
    cancelled: Option<&AtomicBool>,
    publish: impl Future<Output = Result<()>>,
) {
    if let Err(error) = tokio::time::timeout(timeout, publish)
        .await
        .unwrap_or_else(|_| {
            if let Some(cancelled) = cancelled {
                cancelled.store(true, Ordering::Release);
            }
            Err(anyhow::anyhow!("cleanup timed out"))
        })
    {
        if tracing::dispatcher::has_been_set() {
            tracing::warn!(sink, %error, "public highlights sink cleanup failed");
        } else {
            eprintln!("warning: public highlights {sink} sink cleanup failed: {error}");
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn directory_cleanup_timeout_cancels_publish() {
    let cancelled = AtomicBool::new(false);
    clear_sink(
        "directory",
        Duration::ZERO,
        Some(&cancelled),
        std::future::pending(),
    )
    .await;
    assert!(cancelled.load(Ordering::Acquire));
}

fn ensure_public_dir(dir: &Path) -> Result<()> {
    let mut missing = Vec::new();
    for path in dir.ancestors().take_while(|p| !p.as_os_str().is_empty()) {
        match path.metadata() {
            Ok(metadata) => {
                ensure!(metadata.is_dir(), "{} is not a directory", path.display());
                break;
            }
            Err(error) if error.kind() == ErrorKind::NotFound => missing.push(path),
            Err(error) => return Err(error.into()),
        }
    }
    for path in missing.into_iter().rev() {
        match fs::create_dir(path) {
            Ok(()) => {
                #[cfg(unix)]
                fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
            }
            Err(error) if error.kind() == ErrorKind::AlreadyExists && path.is_dir() => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

async fn publish_directory(
    dir: PathBuf,
    snapshot: Arc<CachedHighlights>,
    is_cancelled: impl Fn() -> bool + Send + 'static,
) -> Result<()> {
    tokio::task::spawn_blocking(move || {
        ensure!(!is_cancelled(), "directory sink publish cancelled");
        ensure_public_dir(&dir)?;
        let mut first_error = None;
        for (name, _, body) in objects(&snapshot) {
            ensure!(!is_cancelled(), "directory sink publish cancelled");
            let publish = || -> Result<()> {
                let mut file = tempfile::Builder::new()
                    .prefix(".highlights-")
                    .tempfile_in(&dir)?;
                file.write_all(body)?;
                #[cfg(unix)]
                file.as_file()
                    .set_permissions(fs::Permissions::from_mode(0o644))?;
                ensure!(!is_cancelled(), "directory sink publish cancelled");
                file.persist(dir.join(name))?;
                Ok(())
            };
            if let Err(error) = publish() {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    })
    .await?
}

async fn publish_nats(
    nats: &nats::Client,
    snapshot: &CachedHighlights,
    is_stale: &(impl Fn() -> bool + Sync),
) -> Result<()> {
    nats.publish(
        objects(snapshot).map(|(name, _, bytes)| (name, bytes.as_ref())),
        is_stale,
    )
    .await
}

#[cfg(test)]
#[tokio::test]
async fn cancelled_directory_publish_does_not_replace_snapshots() {
    let dir = tempfile::tempdir().unwrap();
    let snapshot = Arc::new(CachedHighlights::empty().unwrap());
    for (name, _, _) in objects(&snapshot) {
        fs::write(dir.path().join(name), b"existing").unwrap();
    }
    let error = publish_directory(dir.path().into(), Arc::clone(&snapshot), || true)
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "directory sink publish cancelled");
    for (name, _, _) in objects(&snapshot) {
        assert_eq!(fs::read(dir.path().join(name)).unwrap(), b"existing");
    }
}

fn objects(s: &CachedHighlights) -> [(&'static str, &'static str, &axum::body::Bytes); 2] {
    [
        ("highlights.json", "application/json", &s.json),
        ("highlights.bin", "application/octet-stream", &s.bin),
    ]
}

pub(super) struct SinkDispatch {
    tx: watch::Sender<Option<(u64, Arc<CachedHighlights>)>>,
    generation: Arc<AtomicU64>,
    shutdown: watch::Sender<bool>,
    workers: Mutex<Vec<(&'static str, JoinHandle<()>)>>,
    directory_cancelled: Arc<AtomicBool>,
}

impl SinkDispatch {
    pub fn start(sinks: &HighlightsSinks) -> Self {
        let (tx, _) = watch::channel(None);
        let (shutdown, _) = watch::channel(false);
        let mut workers = Vec::new();
        let generation = Arc::new(AtomicU64::new(0));
        let directory_cancelled = Arc::new(AtomicBool::new(false));
        if let Some(dir) = sinks.directory.clone() {
            let cancelled = Arc::clone(&directory_cancelled);
            let current = Arc::clone(&generation);
            workers.push(spawn_worker(
                "directory",
                tx.subscribe(),
                shutdown.subscribe(),
                Arc::clone(&generation),
                move |expected_gen, snapshot| {
                    let current = Arc::clone(&current);
                    let cancelled = Arc::clone(&cancelled);
                    publish_directory(dir.clone(), snapshot, move || {
                        cancelled.load(Ordering::Acquire)
                            || current.load(Ordering::Acquire) != expected_gen
                    })
                },
            ));
        }
        if let Some(s3) = sinks.s3.clone() {
            let current = Arc::clone(&generation);
            workers.push(spawn_worker(
                "s3",
                tx.subscribe(),
                shutdown.subscribe(),
                Arc::clone(&generation),
                move |expected_gen, snapshot| {
                    let current = Arc::clone(&current);
                    let s3 = Arc::clone(&s3);
                    async move {
                        s3.publish(&snapshot, &|| {
                            current.load(Ordering::Acquire) != expected_gen
                        })
                        .await
                    }
                },
            ));
        }
        if let Some(nats) = sinks.nats.clone() {
            let current = Arc::clone(&generation);
            workers.push(spawn_worker(
                "nats",
                tx.subscribe(),
                shutdown.subscribe(),
                Arc::clone(&generation),
                move |expected_gen, snapshot| {
                    let current = Arc::clone(&current);
                    let nats = Arc::clone(&nats);
                    async move {
                        publish_nats(&nats, &snapshot, &|| {
                            current.load(Ordering::Acquire) != expected_gen
                        })
                        .await
                    }
                },
            ));
        }
        Self {
            tx,
            generation,
            shutdown,
            workers: Mutex::new(workers),
            directory_cancelled,
        }
    }

    pub fn send(&self, snapshot: Arc<CachedHighlights>) {
        self.tx.send_modify(|slot| {
            let generation = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
            *slot = Some((generation, snapshot));
        });
    }

    pub fn clear_pending(&self) {
        self.tx.send_modify(|slot| {
            self.generation.fetch_add(1, Ordering::AcqRel);
            *slot = None;
        });
    }

    pub async fn drain(&self, timeout: Duration) {
        let mut workers = self.workers.lock().await;
        let deadline = Instant::now() + timeout;
        self.shutdown.send_replace(true);
        futures_util::future::join_all(workers.drain(..).map(|(sink, mut worker)| async move {
            if !matches!(
                tokio::time::timeout_at(deadline, &mut worker).await,
                Ok(Ok(()))
            ) {
                if sink == "directory" {
                    // Aborting the worker does not stop an already-running blocking publish.
                    self.directory_cancelled.store(true, Ordering::Release);
                }
                worker.abort();
                tracing::warn!(
                    sink,
                    "public highlights sink did not finish draining before shutdown"
                );
            }
        }))
        .await;
    }
}

fn spawn_worker<F>(
    sink: &'static str,
    mut updates: watch::Receiver<Option<(u64, Arc<CachedHighlights>)>>,
    mut shutdown: watch::Receiver<bool>,
    generation: Arc<AtomicU64>,
    publish: impl Fn(u64, Arc<CachedHighlights>) -> F + Send + 'static,
) -> (&'static str, JoinHandle<()>)
where
    F: Future<Output = Result<()>> + Send + 'static,
{
    let worker = tokio::spawn(async move {
        let mut changed = tokio::select! {
            biased;
            changed = updates.changed() => changed.is_ok(),
            _ = shutdown.changed() => updates.has_changed().unwrap_or(false),
        };
        while changed {
            let snapshot = updates.borrow_and_update().clone();
            let mut delay = RETRY_INITIAL;
            changed = loop {
                let failed = if let Some((expected_gen, snapshot)) = &snapshot
                    && let Err(error) = publish(*expected_gen, Arc::clone(snapshot)).await
                    && generation.load(Ordering::Acquire) == *expected_gen
                {
                    tracing::warn!(sink, %error, "public highlights sink failed");
                    true
                } else {
                    false
                };
                if *shutdown.borrow() {
                    break updates.has_changed().unwrap_or(false);
                }
                tokio::select! {
                    biased;
                    changed = updates.changed() => break changed.is_ok(),
                    stopping = shutdown.changed() => {
                        if stopping.is_err() {
                            return;
                        }
                        let queued = updates.has_changed().unwrap_or(false);
                        if queued || !failed {
                            break queued;
                        }
                        // A failed snapshot in backoff gets one last attempt.
                    }
                    () = tokio::time::sleep(delay), if failed => delay = (delay * 2).min(RETRY_MAX),
                }
            };
        }
    });
    (sink, worker)
}

struct S3 {
    base: Url,
    region: String,
    credentials: Option<(String, String)>,
    http: reqwest::Client,
}

impl S3 {
    async fn publish(
        &self,
        snapshot: &CachedHighlights,
        is_stale: &(impl Fn() -> bool + Sync),
    ) -> Result<()> {
        let [(json, json_type, json_body), (bin, bin_type, bin_body)] = objects(snapshot);
        let (json, bin) = tokio::join!(
            self.put(json, json_type, json_body, is_stale),
            self.put(bin, bin_type, bin_body, is_stale),
        );
        json.and(bin)
    }

    async fn put(
        &self,
        name: &str,
        content_type: &str,
        body: &axum::body::Bytes,
        is_stale: &(impl Fn() -> bool + Sync),
    ) -> Result<()> {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .expect("HTTP URL")
            .pop_if_empty()
            .push(name);
        let mut request = self
            .http
            .put(url.clone())
            .header("content-type", content_type);
        if let Some((id, secret)) = &self.credentials {
            let payload_hash = nexus_core::sha256(body);
            let now = chrono::Utc::now();
            let date = now.format("%Y%m%d");
            let stamp = now.format("%Y%m%dT%H%M%SZ");
            let host = &url[Position::BeforeHost..Position::AfterPort];
            let scope = format!("{date}/{}/s3/aws4_request", self.region);
            let signed = "host;x-amz-content-sha256;x-amz-date";
            let canonical = format!(
                "PUT\n{}\n\nhost:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{stamp}\n\n{signed}\n{payload_hash}",
                canonical_path(url.path()),
            );
            let digest = nexus_core::sha256(canonical.as_bytes());
            let to_sign = format!("AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{digest}");
            let date_key = hmac(
                format!("AWS4{secret}").as_bytes(),
                date.to_string().as_bytes(),
            );
            let region_key = hmac(&date_key, self.region.as_bytes());
            let service_key = hmac(&region_key, b"s3");
            let signing_key = hmac(&service_key, b"aws4_request");
            let signature = hex::encode(hmac(&signing_key, to_sign.as_bytes()));
            request = request
                .header("x-amz-content-sha256", payload_hash)
                .header("x-amz-date", stamp.to_string())
                .header("authorization", format!(
                    "AWS4-HMAC-SHA256 Credential={id}/{scope}, SignedHeaders={signed}, Signature={signature}",
                ));
        }
        ensure!(!is_stale(), "S3 snapshot publication superseded");
        let status = request
            .body(body.clone())
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .context("snapshot S3 PUT failed")?
            .status();
        ensure!(status.is_success(), "snapshot S3 PUT returned {status}");
        Ok(())
    }
}

fn canonical_path(path: &str) -> String {
    let mut out = String::new();
    for (i, segment) in path.split('/').enumerate() {
        if i != 0 {
            out.push('/');
        }
        for byte in percent_decode_str(segment) {
            if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
                out.push(char::from(byte));
            } else {
                use std::fmt::Write;
                write!(out, "%{byte:02X}").expect("writing to String");
            }
        }
    }
    out
}

fn hmac(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(message);
    mac.finalize().into_bytes().into()
}
