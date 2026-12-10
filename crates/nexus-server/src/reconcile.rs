//! Reconcile workload credentials without exposing their plaintext to the caller.

mod files;

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use nexus_core::{NexusConfig, TrackConfig, now};
use serde::Deserialize;

use crate::{
    auth::{any_token_claim, generate_token, random, token_matches, token_scope_item},
    db::{NexusStore, StoreError, Token, TokenReconcileSession},
    web::validated_effective_tracks,
};
use files::{InstallError, LOCK_TIMEOUT, LockBudgets, ParentLookup, Target};

pub use crate::db::WORKLOAD_PRINCIPAL_ISSUER;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconcileSpec {
    pub tokens: Vec<ManagedTokenSpec>,
}

impl ReconcileSpec {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let input = fs::read_to_string(path).context("read workload token spec")?;
        // Parser diagnostics can include raw source; don't echo declarations on error.
        let parsed = match path.extension().and_then(|ext| ext.to_str()) {
            Some("json") => parse_json(&input),
            Some("toml") => toml::from_str(&input).ok(),
            _ => parse_json(&input).or_else(|| toml::from_str(&input).ok()),
        };
        parsed.context("invalid workload token spec")
    }
}

fn parse_json(input: &str) -> Option<ReconcileSpec> {
    let value: serde_json::Value = serde_json::from_str(input).ok()?;
    if !value.is_object() {
        return None;
    }
    // Deserialize the original input so duplicate declaration keys still fail.
    serde_json::from_str(input).ok()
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
                && spec
                    .tracks
                    .iter()
                    .all(|id| tracks.iter().any(|t| t.id == *id && t.enabled)),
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
    ensure!(
        cfg!(target_os = "linux"),
        "workload token reconciliation is only supported on Linux where POSIX ACL enforcement is available"
    );
    const TOKEN_BODY_BYTES: usize = 32 + 1 + 43;
    ensure!(
        config
            .site
            .token_prefix
            .len()
            .checked_add(TOKEN_BODY_BYTES)
            .is_some_and(|len| len <= files::MAX_CREDENTIAL_BYTES),
        "site.token_prefix produces credentials exceeding the {} byte limit",
        files::MAX_CREDENTIAL_BYTES
    );
    let tracks = validated_effective_tracks(config)?;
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

    let mut session = store.begin_token_reconciliation().await?;
    let mut active = HashMap::<String, Vec<Token>>::new();
    let mut cleanup = Vec::new();
    let mut errors = Vec::new();
    let mut summary = ReconcileSummary::default();
    for row in session.pending_managed_tokens().await? {
        if let Some(name) = &row.managed_name {
            if row.revoked_at.is_some() {
                cleanup.push(row);
            } else if names.contains(name) {
                active.entry(name.clone()).or_default().push(row);
            } else {
                match session
                    .revoke_managed_token(&row.id, name, now(), false)
                    .await
                {
                    Ok(()) => {
                        summary.revoked += 1;
                        cleanup.push(row);
                    }
                    Err(error @ StoreError::Backend(_)) => return Err(error.into()),
                    Err(error) => {
                        errors.push(format!("revoke removed workload token {name}: {error:#}"))
                    }
                }
            }
        }
    }
    let decl_by_name: HashMap<_, _> = declarations
        .iter()
        .map(|decl| (decl.name.as_str(), decl))
        .collect();
    let scope = &config.auth.upload_scope;
    let mut lock_budgets = LockBudgets::new();
    audit_exposure(
        &mut *session,
        &decl_by_name,
        scope,
        &mut active,
        &mut cleanup,
        &mut summary,
        &mut lock_budgets,
    )
    .await?;
    let mut active_by_id: HashMap<_, _> = active
        .values_mut()
        .flatten()
        .map(|row| (row.id.clone(), row))
        .collect();
    let mut blocking_owner = HashMap::new();
    for decl in &declarations {
        if let Ok(ParentLookup::Ready(mut parent)) = files::parent(&decl.path, false)
            && parent
                .lock_exclusive_budget(&mut lock_budgets, Duration::from_millis(200))
                .await
                .is_ok()
            && let Ok(Target::File { file, foreign }) = parent.open_target()
            && let Ok(Some(raw)) = files::read(&file)
            && let Some((_, id, digest)) = any_token_claim(raw.trim_end_matches(['\r', '\n']))
            && let Some(row) = active_by_id.get_mut(id)
            && let Some(path) = decl.path.to_str()
            && row.managed_output_path.as_deref() == Some(path)
            && token_matches(&row.digest, &digest)
            && let Some(owner) = row.managed_name.as_deref()
            && owner != decl.name
        {
            let owner_decl = decl_by_name[owner];
            if grant_withdrawn(row, owner_decl, scope)
                || owner_decl
                    .permissions
                    .requires_rotation(&file)
                    .unwrap_or(true)
            {
                revoke_active(&mut *session, row, &mut summary).await?;
                if !foreign {
                    cleanup.push((**row).clone());
                }
            } else {
                blocking_owner.insert(decl.name.as_str(), owner.to_owned());
            }
        }
    }
    drop(active_by_id);
    for rows in active.values_mut() {
        rows.retain(|row| row.revoked_at.is_none());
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
                .is_some_and(|owner| !ready.contains(owner.as_str()))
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
        let mut older = active.remove(&decl.name).unwrap_or_default();
        let (keep, replaced_foreign) = match cutover(
            &mut *session,
            config,
            decl,
            &mut older,
            &decl_by_name,
            &mut active,
            &mut summary,
            &mut lock_budgets,
        )
        .await
        {
            Ok(keep) => keep,
            Err(error) if matches!(error.downcast_ref(), Some(StoreError::Backend(_))) => {
                return Err(error);
            }
            Err(error) => {
                errors.push(format!("reconcile workload token {}: {error:#}", decl.name));
                continue;
            }
        };
        cleanup.extend(replaced_foreign);
        for row in older.into_iter().filter(|row| row.id != keep) {
            if row.revoked_at.is_some() {
                cleanup.push(row);
                continue;
            }
            match session
                .revoke_managed_token(&row.id, &decl.name, now(), false)
                .await
            {
                Ok(()) => {
                    summary.revoked += 1;
                    cleanup.push(row);
                }
                Err(error @ StoreError::Backend(_)) => return Err(error.into()),
                Err(error) => errors.push(format!(
                    "revoke older workload token {}: {error:#}",
                    decl.name
                )),
            }
        }
    }
    let mut queued = HashSet::new();
    for row in cleanup.iter().filter(|row| queued.insert(row.id.as_str())) {
        if let Err(error) = clean_retired(&mut *session, row, &mut lock_budgets).await {
            if matches!(error.downcast_ref(), Some(StoreError::Backend(_))) {
                return Err(error);
            }
            errors.push(format!(
                "clean retired workload token {}: {error:#}",
                row.managed_name.as_deref().unwrap_or_default()
            ));
        }
    }
    ensure!(errors.is_empty(), "{}", errors.join("; "));
    Ok(summary)
}

async fn revoke_active(
    session: &mut dyn TokenReconcileSession,
    row: &mut Token,
    summary: &mut ReconcileSummary,
) -> Result<()> {
    let name = row
        .managed_name
        .as_deref()
        .context("missing managed token name")?;
    let at = now();
    session
        .revoke_managed_token(&row.id, name, at, false)
        .await?;
    row.revoked_at = Some(at);
    summary.revoked += 1;
    Ok(())
}

async fn audit_exposure(
    session: &mut dyn TokenReconcileSession,
    decl_by_name: &HashMap<&str, &Declaration>,
    scope: &str,
    active: &mut HashMap<String, Vec<Token>>,
    cleanup: &mut Vec<Token>,
    summary: &mut ReconcileSummary,
    lock_budgets: &mut LockBudgets,
) -> Result<()> {
    let mut by_path = BTreeMap::<_, Vec<_>>::new();
    for (name, rows) in active.iter_mut() {
        for row in rows {
            if let Some(path) = &row.managed_output_path {
                by_path
                    .entry(path.clone())
                    .or_default()
                    .push((decl_by_name[name.as_str()], row));
            }
        }
    }
    for (path, rows) in by_path {
        let Ok(path) = files::normalize(Path::new(&path)) else {
            continue;
        };
        let mut parent = match files::parent_for_audit(&path) {
            Ok(ParentLookup::Ready(parent)) => parent,
            Ok(ParentLookup::Unsafe(_)) => {
                for (_, row) in rows {
                    revoke_active(session, row, summary).await?;
                    cleanup.push(row.clone());
                }
                continue;
            }
            Ok(ParentLookup::Missing) | Err(_) => {
                for (decl, row) in rows {
                    if grant_withdrawn(row, decl, scope) {
                        revoke_active(session, row, summary).await?;
                        cleanup.push(row.clone());
                    }
                }
                continue;
            }
        };
        let _ = parent
            .lock_exclusive_budget(lock_budgets, Duration::from_millis(200))
            .await;
        let published = parent.open_target();
        let published_read = match &published {
            Ok(Target::File {
                file,
                foreign: false,
            }) => Some(files::read(file)),
            _ => None,
        };
        for (decl, row) in rows {
            let staging = parent.open_staging(&row.id);
            let published_exposed = target_is_exposed(&published, row, decl_by_name);
            let staging_exposed = target_is_exposed(&staging, row, decl_by_name);
            let withdrawn = grant_withdrawn(row, decl, scope);
            if !withdrawn && !published_exposed && !staging_exposed {
                continue;
            }
            revoke_active(session, row, summary).await?;
            let clean_published = match &published {
                Ok(Target::Missing) => false,
                Ok(Target::File { foreign: false, .. }) => published_read
                    .as_ref()
                    .is_none_or(|read| read_needs_cleanup(read, row)),
                _ => true,
            };
            let clean_staging = match staging {
                Ok(Target::Missing) => false,
                Ok(Target::File {
                    file,
                    foreign: false,
                }) => read_needs_cleanup(&files::read(&file), row),
                _ => true,
            };
            if withdrawn || clean_published || clean_staging {
                cleanup.push(row.clone());
            }
        }
    }
    for rows in active.values_mut() {
        rows.retain(|row| row.revoked_at.is_none());
    }
    Ok(())
}

fn read_needs_cleanup(read: &Result<Option<String>>, row: &Token) -> bool {
    match read {
        Ok(Some(raw)) => any_token_claim(raw.trim_end_matches(['\r', '\n']))
            .is_some_and(|(_, id, digest)| row.id == id && token_matches(&row.digest, &digest)),
        Ok(None) => false,
        Err(_) => true,
    }
}

fn list_exceeds(existing: Option<&[String]>, allowed: Option<&[String]>) -> bool {
    let Some(allowed) = allowed else {
        return false;
    };
    match existing {
        None => true,
        Some(existing) => existing.iter().any(|item| !allowed.contains(item)),
    }
}

fn grant_withdrawn(row: &Token, decl: &Declaration, scope: &str) -> bool {
    row.managed_reader_gid
        .is_some_and(|gid| decl.permissions.reader_gid() != Some(gid))
        || row.scopes.iter().any(|existing| existing != scope)
        || list_exceeds(row.track_scope.as_deref(), decl.tracks.as_deref())
        || list_exceeds(row.subject_allowlist.as_deref(), decl.subjects.as_deref())
}

fn target_is_exposed(
    target: &Result<Target>,
    row: &Token,
    decl_by_name: &HashMap<&str, &Declaration>,
) -> bool {
    match target {
        Ok(Target::ForeignUnsafe | Target::Hardlinked | Target::File { foreign: true, .. }) => true,
        Ok(Target::Unreadable(stat)) => files::stat_is_exposed(stat),
        Ok(Target::File {
            file,
            foreign: false,
        }) => requires_rotation(row, file, decl_by_name),
        _ => false,
    }
}

fn requires_rotation(
    row: &Token,
    file: &fs::File,
    decl_by_name: &HashMap<&str, &Declaration>,
) -> bool {
    row.managed_name
        .as_deref()
        .and_then(|name| decl_by_name.get(name))
        .is_none_or(|owner| owner.permissions.requires_rotation(file).unwrap_or(true))
}

async fn revoke_path(
    session: &mut dyn TokenReconcileSession,
    path: &str,
    older: &mut [Token],
    remaining: &mut HashMap<String, Vec<Token>>,
    summary: &mut ReconcileSummary,
) -> Result<()> {
    revoke_matching_at_path(session, path, older, remaining, summary, |_| true).await?;
    Ok(())
}

async fn revoke_exposed_at_path(
    session: &mut dyn TokenReconcileSession,
    path: &str,
    file: &fs::File,
    decl_by_name: &HashMap<&str, &Declaration>,
    older: &mut [Token],
    remaining: &mut HashMap<String, Vec<Token>>,
    summary: &mut ReconcileSummary,
) -> Result<bool> {
    revoke_matching_at_path(session, path, older, remaining, summary, |row| {
        requires_rotation(row, file, decl_by_name)
    })
    .await
}

async fn revoke_matching_at_path(
    session: &mut dyn TokenReconcileSession,
    path: &str,
    older: &mut [Token],
    remaining: &mut HashMap<String, Vec<Token>>,
    summary: &mut ReconcileSummary,
    matches: impl Fn(&Token) -> bool,
) -> Result<bool> {
    let mut revoked = false;
    for mut row in session
        .pending_managed_tokens()
        .await?
        .into_iter()
        .filter(|row| {
            row.revoked_at.is_none()
                && row.managed_output_path.as_deref() == Some(path)
                && matches(row)
        })
    {
        revoke_active(session, &mut row, summary).await?;
        revoked = true;
        if let Some(cached) = older.iter_mut().find(|older| older.id == row.id) {
            cached.revoked_at = row.revoked_at;
        }
        if let Some(rows) = row
            .managed_name
            .as_deref()
            .and_then(|name| remaining.get_mut(name))
        {
            rows.retain(|older| older.id != row.id);
        }
    }
    Ok(revoked)
}

#[allow(clippy::too_many_arguments)]
async fn cutover(
    session: &mut dyn TokenReconcileSession,
    config: &NexusConfig,
    decl: &Declaration,
    older: &mut [Token],
    decl_by_name: &HashMap<&str, &Declaration>,
    remaining: &mut HashMap<String, Vec<Token>>,
    summary: &mut ReconcileSummary,
    lock_budgets: &mut LockBudgets,
) -> Result<(String, Option<Token>)> {
    let subject = format!("workload:{}", decl.name);
    let principal = session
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
    let mut parent = match files::parent(&decl.path, true)? {
        ParentLookup::Ready(parent) => parent,
        ParentLookup::Missing => anyhow::bail!("output parent disappeared"),
        ParentLookup::Unsafe(error) => {
            revoke_path(session, path, older, remaining, summary).await?;
            return Err(error);
        }
    };
    if let Err(error) = parent
        .lock_exclusive_budget(lock_budgets, LOCK_TIMEOUT)
        .await
    {
        let published = parent.open_target();
        revoke_matching_at_path(session, path, older, remaining, summary, |row| {
            target_is_exposed(&published, row, decl_by_name)
                || target_is_exposed(&parent.open_staging(&row.id), row, decl_by_name)
                || row
                    .managed_name
                    .as_deref()
                    .and_then(|name| decl_by_name.get(name))
                    .is_some_and(|decl| grant_withdrawn(row, decl, scope))
        })
        .await?;
        return Err(error);
    }
    let mut replaced_foreign = None;
    let existing = match parent.open_target()? {
        Target::Missing => None,
        Target::Unsafe => anyhow::bail!("credential output must be a singly linked regular file"),
        Target::Hardlinked => {
            revoke_path(session, path, older, remaining, summary).await?;
            anyhow::bail!(
                "credential output is a hardlinked regular file; revoked active managed credentials for this path (credential output must be a singly linked regular file)"
            );
        }
        Target::ForeignUnsafe => {
            revoke_path(session, path, older, remaining, summary).await?;
            anyhow::bail!(
                "credential output is unsafe and owned by another user; revoked active managed credentials for this path"
            );
        }
        Target::Unreadable(stat) => {
            if files::stat_is_exposed(&stat) {
                revoke_path(session, path, older, remaining, summary).await?;
                anyhow::bail!(
                    "credential output is unreadable and exposed; revoked active managed credentials for this path"
                );
            }
            anyhow::bail!("credential output is unreadable");
        }
        Target::File { file, foreign } => {
            if foreign {
                revoke_path(session, path, older, remaining, summary).await?;
            }
            let raw = files::read(&file);
            let verified = if let Some((found_prefix, id, digest)) = raw
                .as_ref()
                .ok()
                .and_then(|raw| raw.as_deref())
                .and_then(|raw| any_token_claim(raw.trim_end_matches(['\r', '\n'])))
                && let Some(mut row) = session.token(id).await?
                && row.managed_output_path.as_deref() == Some(path)
                && token_matches(&row.digest, &digest)
                && let Some(actual_name) = row.managed_name.as_deref()
            {
                let same_owner = actual_name == decl.name;
                let owner_decl = decl_by_name.get(actual_name);
                if foreign && !same_owner && owner_decl.is_some() {
                    anyhow::bail!(
                        "preserving foreign-owned workload credential output for {actual_name}"
                    );
                }
                if row.revoked_at.is_none()
                    && owner_decl.is_some_and(|owner| {
                        grant_withdrawn(&row, owner, scope)
                            || owner.permissions.requires_rotation(&file).unwrap_or(true)
                    })
                {
                    revoke_active(session, &mut row, summary).await?;
                    if !same_owner {
                        if let Some(rows) = row
                            .managed_name
                            .as_deref()
                            .and_then(|name| remaining.get_mut(name))
                        {
                            rows.retain(|older| older.id != row.id);
                        }
                        anyhow::bail!(
                            "revoked exposed token for {}; preserving workload credential output until the next pass",
                            row.managed_name.as_deref().unwrap_or_default()
                        );
                    }
                    if let Some(older) = older.iter_mut().find(|older| older.id == row.id) {
                        older.revoked_at = row.revoked_at;
                    }
                }
                if !same_owner
                    && row.revoked_at.is_none()
                    && let Some(owner) = owner_decl
                {
                    anyhow::bail!(
                        "refusing to overwrite active managed credential of workload {} at workload credential output path",
                        owner.name
                    );
                }
                if !foreign
                    && row.revoked_at.is_none()
                    && same_owner
                    && found_prefix == prefix
                    && principal_id == Some(row.principal_id.as_str())
                    && row.scopes.as_slice() == std::slice::from_ref(scope)
                    && row.track_scope == decl.tracks
                    && row.subject_allowlist == decl.subjects
                    && !grant_withdrawn(&row, decl, scope)
                    && row
                        .expires_at
                        .is_some_and(|exp| exp > at + decl.rotate_before && exp <= at + decl.ttl)
                {
                    // Record the grant before the file can expose this bearer to the group.
                    if let Some(gid) = decl.permissions.reader_gid()
                        && row.managed_reader_gid.is_none()
                    {
                        session
                            .record_managed_reader_gid(id, &decl.name, gid)
                            .await?;
                    }
                    if !decl.permissions.matches(&file)? {
                        decl.permissions.apply(&file)?;
                    }
                    file.sync_all()?;
                    parent.sync()?;
                    confirm_active(session, id).await?;
                    summary.kept += 1;
                    return Ok((id.to_owned(), None));
                }
                if foreign {
                    replaced_foreign = Some(row);
                }
                true
            } else {
                false
            };
            if !verified && foreign {
                anyhow::bail!(
                    "refusing to overwrite foreign-owned unmanaged file at workload credential output path; revoked active managed credentials for this path"
                );
            }
            if !verified
                && revoke_exposed_at_path(
                    session,
                    path,
                    &file,
                    decl_by_name,
                    older,
                    remaining,
                    summary,
                )
                .await?
            {
                anyhow::bail!(
                    "refusing to overwrite exposed unmanaged file at workload credential output path; revoked active managed credentials for this path"
                );
            }
            raw?;
            ensure!(
                verified,
                "refusing to overwrite unmanaged file at workload credential output path"
            );
            Some(file)
        }
    };

    let principal = session
        .provision_principal(&random()?, WORKLOAD_PRINCIPAL_ISSUER, &subject)
        .await?;
    ensure!(
        principal.disabled_at.is_none(),
        "workload principal {subject} is disabled"
    );
    let (id, digest, formatted) = generate_token(prefix)?;
    session
        .create_managed_token(Token {
            id: id.clone(),
            digest,
            principal_id: principal.id,
            scopes: vec![scope.clone()],
            track_scope: decl.tracks.clone(),
            subject_allowlist: decl.subjects.clone(),
            expires_at: Some(at + decl.ttl),
            revoked_at: None,
            last_used_at: None,
            managed_name: Some(decl.name.clone()),
            managed_output_path: Some(path.to_owned()),
            managed_cleaned_at: None,
            managed_reader_gid: decl.permissions.reader_gid(),
        })
        .await?;
    match parent.install(&id, &formatted, decl.permissions, existing.as_ref()) {
        Ok(()) => {}
        Err(InstallError::PreRename(error)) => {
            session
                .revoke_managed_token(&id, &decl.name, now(), false)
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
    confirm_active(session, &id).await?;
    summary.minted += 1;
    Ok((id, replaced_foreign))
}

async fn confirm_active(session: &mut dyn TokenReconcileSession, id: &str) -> Result<()> {
    ensure!(
        session
            .token(id)
            .await?
            .is_some_and(|row| row.revoked_at.is_none()),
        "workload token reconciliation lost lock session or credential was revoked"
    );
    Ok(())
}

async fn clean_retired(
    session: &mut dyn TokenReconcileSession,
    row: &Token,
    lock_budgets: &mut LockBudgets,
) -> Result<()> {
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
    match files::parent(&path, false)? {
        ParentLookup::Ready(mut parent) => {
            parent
                .lock_exclusive_budget(lock_budgets, LOCK_TIMEOUT)
                .await?;
            parent.clean_retired(row)?;
        }
        ParentLookup::Missing => {}
        ParentLookup::Unsafe(error) => return Err(error),
    }
    session
        .mark_managed_token_cleaned(&row.id, name, now())
        .await?;
    Ok(())
}

#[test]
fn cleanup_distinguishes_failed_reads_from_nonmatching_contents() {
    let (id, digest, bearer) = generate_token("test_").unwrap();
    let row = Token {
        id,
        digest,
        principal_id: String::new(),
        scopes: vec![],
        track_scope: None,
        subject_allowlist: None,
        expires_at: None,
        revoked_at: None,
        last_used_at: None,
        managed_name: None,
        managed_output_path: None,
        managed_cleaned_at: None,
        managed_reader_gid: None,
    };
    let (_, _, other) = generate_token("test_").unwrap();
    assert!(read_needs_cleanup(&Ok(Some(format!("{bearer}\r\n"))), &row));
    assert!(!read_needs_cleanup(&Ok(Some(other)), &row));
    assert!(!read_needs_cleanup(&Ok(None), &row));
    assert!(read_needs_cleanup(&Err(rustix::io::Errno::IO.into()), &row));
}

#[cfg(all(target_os = "linux", feature = "brick-audit"))]
#[tokio::test]
async fn unchanged_managed_workload_token_keeps_last_used_at() {
    let dir = tempfile::tempdir().unwrap();
    let output_path = dir.path().canonicalize().unwrap().join("token");
    let spec = ReconcileSpec {
        tokens: vec![ManagedTokenSpec {
            name: "test".into(),
            tracks: vec!["audits".into()],
            scope: None,
            subjects: vec![],
            ttl_days: 1,
            rotate_before_days: None,
            output_path: output_path.clone(),
            group: None,
            mode: Some("0400".into()),
        }],
    };
    let store = crate::db::MemoryStore::default();
    let config = NexusConfig::default();
    assert_eq!(reconcile(&store, &config, &spec).await.unwrap().minted, 1);
    let raw = fs::read_to_string(&output_path).unwrap();
    let (id, _) = crate::auth::token_claim(&config.site.token_prefix, &raw).unwrap();
    let at = now();
    store.touch_token_last_used(id, at, 60).await.unwrap();
    assert_eq!(reconcile(&store, &config, &spec).await.unwrap().kept, 1);
    assert_eq!(
        store.token(id).await.unwrap().unwrap().last_used_at,
        Some(at)
    );
    assert_eq!(fs::read_to_string(output_path).unwrap(), raw);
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
    let invalid_json = &["[[]]", "[]", "{}", r#"{"tokens":[],"tokens":[]}"#][..];
    for (ext, empty, invalid) in [
        ("toml", "tokens = []", &["", " \n\t"][..]),
        ("json", r#"{"tokens":[]}"#, invalid_json),
        ("conf", r#"{"tokens":[]}"#, invalid_json),
    ] {
        let path = root.path().join(format!("spec.{ext}"));
        fs::write(&path, empty).unwrap();
        assert!(ReconcileSpec::load(&path).unwrap().tokens.is_empty());
        for input in invalid {
            fs::write(&path, input).unwrap();
            assert!(ReconcileSpec::load(&path).is_err());
        }
    }
}
