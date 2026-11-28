//! Reconcile workload credentials without exposing their plaintext to the caller.

mod files;

use std::{
    collections::{HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use nexus_core::{NexusConfig, TrackConfig, now};
use serde::Deserialize;

use crate::{
    auth::{any_token_claim, generate_token, random, token_matches, token_scope_item},
    db::{NexusStore, Token},
    web::{effective_tracks, track_supported},
};
use files::{InstallError, Target};

pub use crate::db::WORKLOAD_PRINCIPAL_ISSUER;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconcileSpec {
    #[serde(default)]
    pub tokens: Vec<ManagedTokenSpec>,
}

impl ReconcileSpec {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let input = fs::read_to_string(path).context("read workload token spec")?;
        // Parser diagnostics can include raw source; don't echo declarations on error.
        let parsed = match path.extension().and_then(|ext| ext.to_str()) {
            Some("json") => serde_json::from_str(&input).ok(),
            Some("toml") => toml::from_str(&input).ok(),
            _ => serde_json::from_str(&input)
                .ok()
                .or_else(|| toml::from_str(&input).ok()),
        };
        parsed.context("invalid workload token spec")
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedTokenSpec {
    pub name: String,
    pub tracks: Vec<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub subjects: Vec<String>,
    pub ttl_days: u32,
    #[serde(default)]
    pub rotate_before_days: Option<u32>,
    pub output_path: PathBuf,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
}

struct Declaration {
    name: String,
    tracks: Option<Vec<String>>,
    subjects: Option<Vec<String>>,
    ttl: i64,
    rotate_before: i64,
    path: PathBuf,
    permissions: files::Permissions,
}

impl Declaration {
    fn validate(
        spec: &ManagedTokenSpec,
        config: &NexusConfig,
        tracks: &[TrackConfig],
    ) -> Result<Self> {
        let mut name = spec.name.bytes();
        let lower_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        ensure!(
            spec.name.len() <= 64
                && name.next().is_some_and(lower_alnum)
                && name.all(|b| lower_alnum(b) || b"._-".contains(&b)),
            "invalid workload token name"
        );
        ensure!(
            !spec.tracks.is_empty()
                && spec.tracks.iter().all(|id| tracks
                    .iter()
                    .any(|t| t.id == *id && t.enabled && track_supported(t.kind))),
            "tracks must name one or more enabled Nexus tracks"
        );
        let tracks = canonical(&spec.tracks)?;
        let subjects = canonical(&spec.subjects)?;
        let scope = spec.scope.as_ref().unwrap_or(&config.auth.upload_scope);
        ensure!(
            !scope.is_empty()
                && scope.bytes().all(|b| b.is_ascii_graphic())
                && scope == &config.auth.upload_scope,
            "scope must match the configured upload scope"
        );
        ensure!(
            (1..=365).contains(&spec.ttl_days),
            "ttl_days must be in 1..=365"
        );
        let rotate_before = match spec.rotate_before_days {
            Some(days) => {
                ensure!(
                    days >= 1 && days < spec.ttl_days,
                    "rotate_before_days must be at least 1 and less than ttl_days"
                );
                i64::from(days) * 86_400
            }
            None if spec.ttl_days == 1 => 12 * 3600,
            None => i64::from((spec.ttl_days / 3).clamp(1, 7)) * 86_400,
        };
        let path = files::normalize(&spec.output_path)?;
        Ok(Self {
            name: spec.name.clone(),
            tracks,
            subjects,
            ttl: i64::from(spec.ttl_days) * 86_400,
            rotate_before,
            path,
            permissions: files::Permissions::validate(spec.mode.as_deref(), spec.group.as_deref())?,
        })
    }
}

fn canonical(items: &[String]) -> Result<Option<Vec<String>>> {
    ensure!(
        items.len() <= 256 && items.iter().all(|item| token_scope_item(item)),
        "invalid token scope item or list length"
    );
    let mut items = items.to_vec();
    items.sort_unstable();
    items.dedup();
    Ok((!items.is_empty()).then_some(items))
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReconcileSummary {
    pub minted: usize,
    pub kept: usize,
    pub revoked: usize,
}

pub async fn reconcile(
    store: &dyn NexusStore,
    config: &NexusConfig,
    spec: &ReconcileSpec,
) -> Result<ReconcileSummary> {
    config.validate()?;
    let tracks = effective_tracks(config);
    let mut declarations = Vec::with_capacity(spec.tokens.len());
    let mut names = HashSet::new();
    let mut paths = HashSet::new();
    for spec in &spec.tokens {
        let decl = Declaration::validate(spec, config, &tracks)
            .context("invalid workload token declaration")?;
        ensure!(
            names.insert(decl.name.clone()),
            "duplicate workload token name"
        );
        ensure!(
            paths.insert(decl.path.clone()),
            "duplicate workload token output path"
        );
        declarations.push(decl);
    }
    ensure!(
        paths.iter().all(|path| !path
            .ancestors()
            .skip(1)
            .any(|ancestor| paths.contains(ancestor))),
        "a workload token output path is the parent of another output"
    );

    let _guard = store.lock_token_reconciliation().await?;
    let mut active = HashMap::<String, Vec<Token>>::new();
    let mut cleanup = Vec::new();
    let mut errors = Vec::new();
    let mut summary = ReconcileSummary::default();
    for row in store.pending_managed_tokens().await? {
        if let Some(name) = &row.managed_name {
            if row.revoked_at.is_some() {
                cleanup.push(row);
            } else if names.contains(name) {
                active.entry(name.clone()).or_default().push(row);
            } else {
                match store
                    .revoke_managed_token(&row.id, name, now(), false)
                    .await
                {
                    Ok(()) => {
                        summary.revoked += 1;
                        cleanup.push(row);
                    }
                    Err(error) => {
                        errors.push(format!("revoke removed workload token {name}: {error:#}"))
                    }
                }
            }
        }
    }
    let active_by_id: HashMap<&str, &Token> = active
        .values()
        .flatten()
        .map(|row| (row.id.as_str(), row))
        .collect();
    let mut blocking_owner = HashMap::new();
    for decl in &declarations {
        if let Ok(Some(parent)) = files::parent(&decl.path, false)
            && let Ok(Target::File(file)) = parent.open_target()
            && let Ok(Some(raw)) = files::read(&file)
            && let Some((_, id, digest)) = any_token_claim(raw.trim_end_matches(['\r', '\n']))
            && let Some(row) = active_by_id.get(id)
            && row.managed_output_path.as_deref() == decl.path.to_str()
            && token_matches(&row.digest, &digest)
            && let Some(owner) = row.managed_name.as_deref()
            && owner != decl.name
        {
            blocking_owner.insert(decl.name.as_str(), owner);
        }
    }
    let mut pending: Vec<_> = declarations.iter().collect();
    let mut ordered = Vec::with_capacity(pending.len());
    let mut ready = HashSet::new();
    // ponytail: repeated scans are quadratic on reversed chains; use a ready queue if specs grow.
    while !pending.is_empty() {
        let before = pending.len();
        pending.retain(|decl| {
            if blocking_owner
                .get(decl.name.as_str())
                .is_some_and(|owner| !ready.contains(owner))
            {
                return true;
            }
            ordered.push(*decl);
            ready.insert(decl.name.as_str());
            false
        });
        if pending.len() == before {
            let blocked: Vec<_> = pending.iter().map(|decl| decl.name.as_str()).collect();
            errors.push(format!(
                "cyclic workload token output path swap blocks {}; perform a staged move via an intermediate output path",
                blocked.join(", ")
            ));
            break;
        }
    }
    for decl in ordered {
        let older = active.remove(&decl.name).unwrap_or_default();
        let keep = match cutover(store, config, decl, &older, &names, &mut summary).await {
            Ok(keep) => keep,
            Err(error) => {
                errors.push(format!("reconcile workload token {}: {error:#}", decl.name));
                continue;
            }
        };
        for row in older.into_iter().filter(|row| row.id != keep) {
            match store
                .revoke_managed_token(&row.id, &decl.name, now(), false)
                .await
            {
                Ok(()) => {
                    summary.revoked += 1;
                    cleanup.push(row);
                }
                Err(error) => errors.push(format!(
                    "revoke older workload token {}: {error:#}",
                    decl.name
                )),
            }
        }
    }
    for row in cleanup {
        if let Err(error) = clean_retired(store, &row).await {
            errors.push(format!(
                "clean retired workload token {}: {error:#}",
                row.managed_name.as_deref().unwrap_or_default()
            ));
        }
    }
    ensure!(errors.is_empty(), "{}", errors.join("; "));
    Ok(summary)
}

async fn cutover(
    store: &dyn NexusStore,
    config: &NexusConfig,
    decl: &Declaration,
    older: &[Token],
    declared_names: &HashSet<String>,
    summary: &mut ReconcileSummary,
) -> Result<String> {
    let subject = format!("workload:{}", decl.name);
    let principal = store
        .principal_by_subject(WORKLOAD_PRINCIPAL_ISSUER, &subject)
        .await?;
    ensure!(
        !principal.as_ref().is_some_and(|p| p.disabled_at.is_some()),
        "workload principal {subject} is disabled"
    );
    let principal_id = principal.as_ref().map(|p| p.id.as_str());
    let path = decl.path.to_str().context("output path is not UTF-8")?;
    let scope = &config.auth.upload_scope;
    let prefix = &config.site.token_prefix;
    let at = now();
    let parent = files::parent(&decl.path, true)?.context("output parent disappeared")?;
    let existing = match parent.open_target()? {
        Target::Missing => None,
        Target::Unsafe => anyhow::bail!("credential output must be a singly linked regular file"),
        Target::File(file) => {
            let raw = files::read(&file)?;
            let (found_prefix, id, digest) = raw
                .as_deref()
                .and_then(|raw| any_token_claim(raw.trim_end_matches(['\r', '\n'])))
                .context(
                    "refusing to overwrite unmanaged file at workload credential output path",
                )?;
            if older.iter().any(|row| {
                found_prefix == prefix
                    && row.id == id
                    && principal_id == Some(row.principal_id.as_str())
                    && token_matches(&row.digest, &digest)
                    && row.revoked_at.is_none()
                    && row.managed_output_path.as_deref() == Some(path)
                    && row.scopes.as_slice() == std::slice::from_ref(scope)
                    && row.track_scope == decl.tracks
                    && row.subject_allowlist == decl.subjects
                    && row
                        .expires_at
                        .is_some_and(|exp| exp > at + decl.rotate_before && exp <= at + decl.ttl)
            }) {
                if !decl.permissions.matches(&file)? {
                    decl.permissions.apply(&file)?;
                }
                file.sync_all()?;
                parent.sync()?;
                summary.kept += 1;
                return Ok(id.to_owned());
            }
            ensure!(
                store.token(id).await?.is_some_and(|row| {
                    row.managed_output_path.as_deref() == Some(path)
                        && token_matches(&row.digest, &digest)
                        && row.managed_name.as_deref().is_some_and(|name| {
                            name == decl.name
                                || !declared_names.contains(name)
                                || row.revoked_at.is_some()
                        })
                }),
                "refusing to overwrite unmanaged file at workload credential output path"
            );
            Some(file)
        }
    };

    let principal = store
        .provision_principal(&random()?, WORKLOAD_PRINCIPAL_ISSUER, &subject)
        .await?;
    ensure!(
        principal.disabled_at.is_none(),
        "workload principal {subject} is disabled"
    );
    let (id, digest, formatted) = generate_token(prefix)?;
    store
        .create_managed_token(Token {
            id: id.clone(),
            digest,
            principal_id: principal.id,
            scopes: vec![scope.clone()],
            track_scope: decl.tracks.clone(),
            subject_allowlist: decl.subjects.clone(),
            expires_at: Some(at + decl.ttl),
            revoked_at: None,
            managed_name: Some(decl.name.clone()),
            managed_output_path: Some(path.to_owned()),
            managed_cleaned_at: None,
        })
        .await?;
    match parent.install(&formatted, decl.permissions, existing.as_ref()) {
        Ok(()) => {}
        Err(InstallError::PreRename(error)) => {
            store
                .revoke_managed_token(&id, &decl.name, now(), true)
                .await
                .with_context(|| {
                    format!(
                        "credential installation failed ({error:#}); could not revoke replacement row"
                    )
                })?;
            return Err(error).context("install workload credential");
        }
        Err(InstallError::PostRename(error)) => {
            return Err(error).context("verify installed workload credential");
        }
    }
    summary.minted += 1;
    Ok(id)
}

async fn clean_retired(store: &dyn NexusStore, row: &Token) -> Result<()> {
    let name = row
        .managed_name
        .as_deref()
        .context("missing managed token name")?;
    let path = row
        .managed_output_path
        .as_deref()
        .context("missing managed output path")?;
    let path =
        files::normalize(Path::new(path)).context("unsafe retired workload credential path")?;
    if let Some(parent) = files::parent(&path, false)? {
        match parent.open_target()? {
            Target::Missing => {}
            Target::Unsafe => anyhow::bail!("preserving unsafe retired workload credential output"),
            Target::File(file) => {
                if files::read(&file)?.is_some_and(|raw| {
                    any_token_claim(raw.trim_end_matches(['\r', '\n'])).is_some_and(
                        |(_, id, digest)| id == row.id && token_matches(&row.digest, &digest),
                    )
                }) {
                    parent
                        .unlink_target(&file)
                        .context("remove retired workload credential")?;
                }
            }
        }
    }
    store
        .mark_managed_token_cleaned(&row.id, name, now())
        .await?;
    Ok(())
}

#[test]
fn spec_loads_json_toml_and_fallback_without_echoing_input() {
    let root = tempfile::tempdir().unwrap();
    for (ext, data) in [
        (
            "json",
            r#"{"tokens":[{"name":"upload","tracks":["audit"],"ttl_days":30,"output_path":"/test/token"}]}"#,
        ),
        (
            "toml",
            "[[tokens]]\nname = 'upload'\ntracks = ['audit']\nttl_days = 30\noutput_path = '/test/token'",
        ),
        ("conf", "tokens = []"),
    ] {
        let path = root.path().join(format!("spec.{ext}"));
        fs::write(&path, data).unwrap();
        let spec = ReconcileSpec::load(&path).unwrap();
        if ext == "conf" {
            assert!(spec.tokens.is_empty());
        } else {
            assert_eq!(spec.tokens[0].name, "upload");
            assert_eq!(spec.tokens[0].ttl_days, 30);
        }
        fs::write(&path, "sensitive_input = 'not-a-declaration'").unwrap();
        let error = ReconcileSpec::load(path).unwrap_err();
        assert!(!format!("{error:#}").contains("not-a-declaration"));
    }
}
