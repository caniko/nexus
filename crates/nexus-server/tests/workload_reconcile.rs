#[cfg(not(target_os = "linux"))]
#[tokio::test]
async fn workload_reconciliation_requires_linux() {
    use nexus_server::{db::MemoryStore, reconcile::*};

    let error = reconcile(
        &MemoryStore::default(),
        &nexus_core::NexusConfig::default(),
        &ReconcileSpec { tokens: vec![] },
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("only supported on Linux"));
}

#[cfg(target_os = "linux")]
mod linux {
    use std::{
        fs::{self, File},
        path::{Path, PathBuf},
        process::{Command, Stdio},
        time::Duration,
    };

    use nexus_core::NexusConfig;
    use nexus_server::{
        db::{MemoryStore, NexusStore, PgStore},
        reconcile::{ManagedTokenSpec, ReconcileSpec, WORKLOAD_PRINCIPAL_ISSUER, reconcile},
    };
    use rustix::fs::{FlockOperation, flock};
    use serde_json::json;
    use tokio::time::{sleep, timeout};

    fn spec(output_path: PathBuf) -> ReconcileSpec {
        ReconcileSpec {
            tokens: vec![ManagedTokenSpec {
                name: "processor".into(),
                tracks: vec!["audits".into()],
                scope: None,
                subjects: vec![],
                ttl_days: 1,
                rotate_before_days: None,
                output_path,
                group: None,
                mode: Some("0400".into()),
            }],
        }
    }

    #[tokio::test]
    async fn workload_credential_size_is_validated_before_mutations() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().canonicalize().unwrap().join("new/token");
        let store = MemoryStore::default();
        let spec = spec(path.clone());
        let mut config = NexusConfig::default();
        config.site.token_prefix = "x".repeat(4021);
        let error = reconcile(&store, &config, &spec).await.unwrap_err();
        assert!(error.to_string().contains("exceeding the 4096 byte limit"));
        assert!(!path.parent().unwrap().exists());
        assert!(
            store
                .principal_by_subject(WORKLOAD_PRINCIPAL_ISSUER, "workload:processor")
                .await
                .unwrap()
                .is_none()
        );

        config.site.token_prefix.pop();
        assert_eq!(reconcile(&store, &config, &spec).await.unwrap().minted, 1);
        assert_eq!(fs::metadata(&path).unwrap().len(), 4096);
        assert_eq!(reconcile(&store, &config, &spec).await.unwrap().kept, 1);
    }

    #[tokio::test]
    async fn workload_parent_lock_blocks_publication_and_unlink() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let path = root.join("token");
        let store = MemoryStore::default();
        let config = NexusConfig::default();

        for (declarations, should_exist) in [
            (spec(path.clone()), false),
            (ReconcileSpec { tokens: vec![] }, true),
        ] {
            let dir = File::open(&root).unwrap();
            flock(&dir, FlockOperation::LockExclusive).unwrap();
            let mut pass = std::pin::pin!(reconcile(&store, &config, &declarations));
            assert!(
                timeout(Duration::from_millis(100), &mut pass)
                    .await
                    .is_err()
            );
            assert_eq!(path.exists(), should_exist);
            drop(dir);
            timeout(Duration::from_secs(5), pass)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(path.exists(), !should_exist);
        }
    }

    async fn postgres() -> (String, PgStore) {
        let url = std::env::var("NEXUS_TEST_DATABASE_URL").unwrap();
        let store = PgStore::connect(&url).await.unwrap();
        store.migrate().await.unwrap();
        (url, store)
    }

    fn traced_reconcile(root: &Path, path: &Path, url: &str, trace: &[&str]) -> Command {
        let spec = root.join("spec.json");
        fs::write(
            &spec,
            json!({"tokens": [{
                "name": "processor", "tracks": ["audits"], "ttl_days": 1,
                "mode": "0400", "output_path": path,
            }]})
            .to_string(),
        )
        .unwrap();
        let mut command = Command::new("strace");
        command
            .args(["-f", "-y"])
            .args(trace)
            .arg("-o")
            .arg(root.join("syscalls"))
            .arg(env!("CARGO_BIN_EXE_nexus-server"))
            .args(["tokens", "reconcile", "--spec"])
            .arg(spec)
            .env("NEXUS_DATABASE_URL", url)
            .env_remove("NEXUS_CONFIG")
            .env_remove("NEXUS_UPLOAD_SCOPE");
        command
    }

    #[tokio::test]
    #[ignore = "requires strace and a fresh disposable PostgreSQL database in NEXUS_TEST_DATABASE_URL"]
    async fn workload_retry_syncs_existing_ancestors() {
        let (url, _) = postgres().await;
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let sub = root.join("sub");
        let path = sub.join("token");
        let failed = traced_reconcile(
            &root,
            &path,
            &url,
            &[
                "-e",
                "trace=mkdirat,fsync",
                "-e",
                "inject=fsync:error=EIO:when=1",
            ],
        )
        .output()
        .unwrap();
        assert!(!failed.status.success() && sub.is_dir() && !path.exists());
        let trace = fs::read_to_string(root.join("syscalls")).unwrap();
        assert!(
            trace.contains("mkdirat(") && trace.contains("EIO (Input/output error) (INJECTED)")
        );

        let retry = traced_reconcile(&root, &path, &url, &["-e", "trace=mkdirat,fsync"])
            .output()
            .unwrap();
        assert!(
            retry.status.success(),
            "{}",
            String::from_utf8_lossy(&retry.stderr)
        );
        let trace = fs::read_to_string(root.join("syscalls")).unwrap();
        assert!(!trace.contains("mkdirat("), "{trace}");
        let synced = |dir: &Path| {
            trace
                .lines()
                .position(|line| {
                    line.contains("fsync(")
                        && line.contains(&format!("<{}>)", dir.display()))
                        && line.ends_with("= 0")
                })
                .unwrap_or_else(|| panic!("missing fsync for {}:\n{trace}", dir.display()))
        };
        assert!(synced(&sub) < synced(&root), "{trace}");
        assert!(path.is_file());
    }

    #[tokio::test]
    #[ignore = "requires strace and a fresh disposable PostgreSQL database in NEXUS_TEST_DATABASE_URL"]
    async fn workload_disconnect_between_commit_and_publication() {
        let (url, store) = postgres().await;
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let path = root.join("token");
        let first = traced_reconcile(
            &root,
            &path,
            &url,
            &[
                "-e",
                "trace=renameat2",
                "-e",
                "inject=renameat2:delay_enter=5s:when=1",
            ],
        )
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
        let first = tokio::task::spawn_blocking(move || first.wait_with_output().unwrap());
        let id = timeout(Duration::from_secs(4), async {
            loop {
                let id: Option<String> = sqlx::query_scalar("SELECT id FROM api_tokens")
                    .fetch_optional(&store.0)
                    .await
                    .unwrap();
                if let Some(id) = id {
                    break id;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(!path.exists());
        let killed: bool = sqlx::query_scalar(
            "SELECT pg_terminate_backend(pid, 2000) FROM pg_locks
             WHERE locktype = 'advisory' AND granted AND database =
               (SELECT oid FROM pg_database WHERE datname = current_database())
               AND objsubid = 1 AND classid = $1::bigint::oid AND objid = $2::bigint::oid",
        )
        .bind(0x6e78_7774_i64)
        .bind(0x7265_636f_i64)
        .fetch_one(&store.0)
        .await
        .unwrap();
        assert!(killed);

        let config = NexusConfig::default();
        let retire = ReconcileSpec { tokens: vec![] };
        let mut successor = std::pin::pin!(reconcile(&store, &config, &retire));
        assert!(
            timeout(Duration::from_millis(200), &mut successor)
                .await
                .is_err()
        );
        let row = store.token(&id).await.unwrap().unwrap();
        assert!(row.revoked_at.is_some() && row.managed_cleaned_at.is_none());
        assert!(!path.exists());

        let first = first.await.unwrap();
        assert!(
            !first.status.success(),
            "{}",
            String::from_utf8_lossy(&first.stderr)
        );
        assert!(path.exists(), "successor must not have unlinked it yet");
        timeout(Duration::from_secs(5), successor)
            .await
            .unwrap()
            .unwrap();
        assert!(!path.exists());
        assert!(
            store
                .token(&id)
                .await
                .unwrap()
                .unwrap()
                .managed_cleaned_at
                .is_some()
        );
    }
}
