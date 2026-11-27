use anyhow::{Context, Result, bail, ensure};
use nexus_core::{
    AuditBundle, AuditTrackSpec, BUNDLE_LIMIT, DandisetMetadata, FILE_LIMIT, ReviewBundle,
    TrackKind, Upload,
    bundle::{Files, valid_dandiset, valid_path, valid_sha},
    canonical_json_bytes,
    feedback::{FeedbackRecord, Timers},
    parse_json, sha256,
};
use serde_json::Value;
use std::{
    collections::HashSet,
    fs,
    io::{ErrorKind, Read},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

fn bounded_file(path: &Path) -> Result<Vec<u8>> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    let meta = file.metadata()?;
    ensure!(meta.is_file(), "{} is not a regular file", path.display());
    ensure!(
        meta.len() <= FILE_LIMIT as u64,
        "{} exceeds the per-file limit",
        path.display()
    );
    let mut result = Vec::new();
    file.take(FILE_LIMIT as u64 + 1).read_to_end(&mut result)?;
    ensure!(
        result.len() <= FILE_LIMIT,
        "{} exceeds the per-file limit",
        path.display()
    );
    Ok(result)
}

pub(crate) fn valid_dir(path: &Path) -> Result<()> {
    ensure!(
        path.symlink_metadata()?.is_dir(),
        "{} is not a regular directory",
        path.display()
    );
    Ok(())
}

pub(crate) fn exists(path: &Path) -> Result<bool> {
    match path.symlink_metadata() {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err).with_context(|| format!("inspect {}", path.display())),
    }
}

pub(crate) fn children(dir: &Path) -> Result<Vec<PathBuf>> {
    valid_dir(dir)?;
    let mut paths = fs::read_dir(dir)?
        .map(|e| e.map(|e| e.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    paths.sort_unstable();
    Ok(paths)
}

pub(crate) fn optional_children(dir: &Path) -> Result<Vec<PathBuf>> {
    if exists(dir)? {
        children(dir)
    } else {
        Ok(Vec::new())
    }
}

fn collect(
    root: &Path,
    dir: &Path,
    manifest: &Path,
    files: &mut Files,
    remaining: &mut usize,
    depth: usize,
) -> Result<()> {
    ensure!(depth < 64, "bundle directory tree is too deep");
    valid_dir(dir)?;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let relative = path
            .strip_prefix(root)?
            .to_str()
            .context("bundle contains a non-UTF-8 path")?;
        ensure!(valid_path(relative), "bundle contains an unsafe path");
        if path == manifest {
            continue;
        }
        let kind = entry.file_type()?;
        if kind.is_dir() {
            collect(root, &path, manifest, files, remaining, depth + 1)?;
        } else if kind.is_file() {
            let bytes = bounded_file(&path)?;
            *remaining = remaining
                .checked_sub(bytes.len())
                .context("bundle exceeds 32 MiB")?;
            files.insert(relative.to_owned(), bytes);
        } else {
            bail!("{} is not a regular file or directory", path.display());
        }
    }
    Ok(())
}

fn manifest(path: &Path) -> Result<(String, Value, usize)> {
    let raw = bounded_file(path)?;
    let doc = parse_json(&raw).with_context(|| format!("parse {}", path.display()))?;
    ensure!(
        raw == canonical_json_bytes(&doc)?,
        "{} is not canonical JSON",
        path.display()
    );
    Ok((sha256(&raw), doc, raw.len()))
}

fn local_bundle(dir: &Path, name: &str) -> Result<(String, Upload)> {
    valid_dir(dir)?;
    let path = dir.join(name);
    let (id, doc, size) = manifest(&path)?;
    let mut files = Files::new();
    let mut remaining = BUNDLE_LIMIT - size;
    collect(dir, dir, &path, &mut files, &mut remaining, 0)?;
    Ok((id, Upload { doc, files }))
}

pub(crate) fn review(dir: &Path) -> Result<ReviewBundle> {
    let (id, upload) = local_bundle(dir, "review.json")?;
    ReviewBundle::validate(&id, upload)
        .with_context(|| format!("validate review {}", dir.display()))
}

pub(crate) fn audit(dir: &Path, spec: &AuditTrackSpec) -> Result<AuditBundle> {
    let (id, upload) = local_bundle(dir, "manifest.json")?;
    AuditBundle::validate_for_track(spec, &id, upload)
        .with_context(|| format!("validate audit {}", dir.display()))
}

pub(crate) fn metadata(file: &Path) -> Result<DandisetMetadata> {
    let id = file
        .file_stem()
        .and_then(|stem| stem.to_str())
        .filter(|id| valid_dandiset(id))
        .context("expected <dandiset_id>.json")?;
    DandisetMetadata::validate(id, parse_json(&bounded_file(file)?)?)
        .with_context(|| format!("validate metadata {}", file.display()))
}

pub(crate) fn json_files(dir: &Path) -> Result<impl Iterator<Item = PathBuf>> {
    Ok(optional_children(dir)?
        .into_iter()
        .filter(|file| file.extension().is_some_and(|ext| ext == "json")))
}

pub(crate) fn feedback(
    file: &Path,
    kind: TrackKind,
    now: i64,
) -> Result<(FeedbackRecord, Timers, Value)> {
    let doc = parse_json(&bounded_file(file)?)?;
    ensure!(
        kind != TrackKind::Dandi || doc.get("dandiset_id").is_some(),
        "DANDI feedback requires dandiset_id"
    );
    let (record, timers) = FeedbackRecord::validate(&doc, now)
        .with_context(|| format!("validate feedback {}", file.display()))?;
    Ok((record, timers, doc))
}

pub(crate) struct ReviewPath {
    path: PathBuf,
    id: String,
    previous: Option<String>,
}

impl ReviewPath {
    pub(crate) fn load(&self) -> Result<ReviewBundle> {
        let bundle = review(&self.path)?;
        ensure!(
            bundle.id == self.id,
            "{} changed during store import",
            self.path.display()
        );
        Ok(bundle)
    }
}

pub(crate) fn reviews(dir: &Path) -> Result<Vec<ReviewPath>> {
    let mut pending = Vec::new();
    for path in optional_children(dir)? {
        valid_dir(&path)?;
        if exists(&path.join("review.json"))? {
            pending.push(review_path(path, None)?);
        } else {
            let dataset = path
                .file_name()
                .and_then(|name| name.to_str())
                .filter(|id| valid_dandiset(id))
                .with_context(|| {
                    format!(
                        "expected a review bundle or Dandiset directory: {}",
                        path.display()
                    )
                })?;
            for child in children(&path)? {
                pending.push(review_path(child, Some(dataset))?);
            }
        }
    }
    let mut outstanding = HashSet::new();
    ensure!(
        pending
            .iter()
            .all(|entry| outstanding.insert(entry.id.clone())),
        "duplicate review in store"
    );
    let mut ordered = Vec::with_capacity(pending.len());
    // ponytail: repeated passes over manifests only; use a ready queue for large supersession graphs.
    while !pending.is_empty() {
        let before = pending.len();
        let mut later = Vec::new();
        for entry in pending {
            if entry
                .previous
                .as_ref()
                .is_some_and(|id| outstanding.contains(id))
            {
                later.push(entry);
            } else {
                outstanding.remove(&entry.id);
                ordered.push(entry);
            }
        }
        ensure!(later.len() < before, "cyclic review supersession");
        pending = later;
    }
    Ok(ordered)
}

fn review_path(path: PathBuf, dataset: Option<&str>) -> Result<ReviewPath> {
    valid_dir(&path)?;
    let (id, doc, _) = manifest(&path.join("review.json"))?;
    if let Some(dataset) = dataset {
        ensure!(
            path.file_name()
                .and_then(|name| name.to_str())
                .filter(|id| valid_sha(id))
                == Some(id.as_str())
                && doc["dandiset"]["id"].as_str() == Some(dataset),
            "{} does not match its store directory identifiers",
            path.display()
        );
    }
    Ok(ReviewPath {
        path,
        id,
        previous: doc["supersedes"].as_str().map(str::to_owned),
    })
}
