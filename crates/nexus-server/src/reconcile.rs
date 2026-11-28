//! Reconcile workload credentials without exposing their plaintext to the caller.

mod files;

use std::{
    collections::{HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use nexus_core::{NexusConfig, now};
use serde::Deserialize;

use crate::{
    auth::{generate_token, random, token_claim, token_matches, token_scope_item},
    db::{NexusStore, Token},
};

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
    fn validate(spec: &ManagedTokenSpec, config: &NexusConfig) -> Result<Self> {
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
                    .all(|id| config.tracks.iter().any(|t| t.id == *id && t.enabled)),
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
        let rotate_before = spec
            .rotate_before_days
            .unwrap_or((spec.ttl_days / 3).min(7));
        ensure!(
            (1..=365).contains(&spec.ttl_days),
            "ttl_days must be in 1..=365"
        );
        ensure!(
            rotate_before < spec.ttl_days,
            "rotate_before_days must be less than ttl_days"
        );
        let path = files::normalize(&spec.output_path)?;
        if let Some(parent) = files::parent(&path, false)? {
            parent.check_target()?;
        }
        Ok(Self {
            name: spec.name.clone(),
            tracks,
            subjects,
            ttl: i64::from(spec.ttl_days) * 86_400,
            rotate_before: i64::from(rotate_before) * 86_400,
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
    let mut declarations = Vec::with_capacity(spec.tokens.len());
    let mut names = HashSet::new();
    let mut paths = HashSet::new();
    for spec in &spec.tokens {
        let decl =
            Declaration::validate(spec, config).context("invalid workload token declaration")?;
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
    for decl in &declarations {
        let subject = format!("workload:{}", decl.name);
        ensure!(
            !store
                .principal_by_subject(WORKLOAD_PRINCIPAL_ISSUER, &subject)
                .await?
                .is_some_and(|p| p.disabled_at.is_some()),
            "workload principal {subject} is disabled"
        );
    }
    let mut active = HashMap::<String, Vec<Token>>::new();
    for row in store.active_managed_tokens().await? {
        if let Some(name) = &row.managed_name {
            active.entry(name.clone()).or_default().push(row);
        }
    }
    let mut summary = ReconcileSummary::default();
    for decl in declarations {
        let older = active.remove(&decl.name).unwrap_or_default();
        let keep = cutover(store, config, &decl, &older, &mut summary)
            .await
            .with_context(|| format!("reconcile workload token {}", decl.name))?;
        for row in older.iter().filter(|row| row.id != keep) {
            revoke(store, &decl.name, row, &paths).await?;
            summary.revoked += 1;
        }
    }
    for (name, rows) in active {
        for row in &rows {
            revoke(store, &name, row, &paths).await?;
            summary.revoked += 1;
        }
    }
    Ok(summary)
}

async fn cutover(
    store: &dyn NexusStore,
    config: &NexusConfig,
    decl: &Declaration,
    older: &[Token],
    summary: &mut ReconcileSummary,
) -> Result<String> {
    let subject = format!("workload:{}", decl.name);
    let principal = store
        .provision_principal(&random()?, WORKLOAD_PRINCIPAL_ISSUER, &subject)
        .await?;
    ensure!(
        principal.disabled_at.is_none(),
        "workload principal {subject} is disabled"
    );

    let path = decl.path.to_str().context("output path is not UTF-8")?;
    let scope = &config.auth.upload_scope;
    let prefix = &config.site.token_prefix;
    let at = now();
    let parent = files::parent(&decl.path, true)?.context("output parent disappeared")?;
    if let Some(file) = parent.open_target()?
        && let Some(raw) = files::read(&file)?
        && let Some((id, digest)) = token_claim(prefix, raw.trim_end_matches(['\r', '\n']))
        && older.iter().any(|row| {
            row.id == id
                && row.principal_id == principal.id
                && token_matches(&row.digest, &digest)
                && row.revoked_at.is_none()
                && row.managed_output_path.as_deref() == Some(path)
                && row.scopes.as_slice() == std::slice::from_ref(scope)
                && row.track_scope == decl.tracks
                && row.subject_allowlist == decl.subjects
                && row
                    .expires_at
                    .is_some_and(|exp| exp > at + decl.rotate_before)
        })
    {
        if !decl.permissions.matches(&file)? {
            decl.permissions.apply(&file)?;
            file.sync_all()?;
        }
        summary.kept += 1;
        return Ok(id.to_owned());
    }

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
        })
        .await?;
    if let Err(error) = parent.install(&formatted, decl.permissions) {
        store
            .revoke_managed_token(&id, &decl.name, now())
            .await
            .with_context(|| {
                format!(
                    "credential installation failed ({error:#}); could not revoke replacement row"
                )
            })?;
        return Err(error).context("install workload credential");
    }
    summary.minted += 1;
    Ok(id)
}

async fn revoke(
    store: &dyn NexusStore,
    name: &str,
    row: &Token,
    paths: &HashSet<PathBuf>,
) -> Result<()> {
    store.revoke_managed_token(&row.id, name, now()).await?;
    if let Some(path) = &row.managed_output_path {
        let path =
            files::normalize(Path::new(path)).context("unsafe retired workload credential path")?;
        if !paths.contains(&path)
            && let Some(parent) = files::parent(&path, false)?
        {
            parent
                .unlink_target()
                .context("remove retired workload credential")?;
        }
    }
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
