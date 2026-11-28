#[cfg(all(unix, not(target_os = "linux")))]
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
#[tokio::test]
async fn workload_rejects_oversized_credentials_before_mutations() {
    use nexus_core::NexusConfig;
    use nexus_server::{
        db::{MemoryStore, NexusStore},
        reconcile::{ManagedTokenSpec, ReconcileSpec, WORKLOAD_PRINCIPAL_ISSUER, reconcile},
    };

    let root = tempfile::tempdir().unwrap();
    let path = root.path().canonicalize().unwrap().join("new/token");
    let store = MemoryStore::default();
    let spec = ReconcileSpec {
        tokens: vec![ManagedTokenSpec {
            name: "processor".into(),
            tracks: vec!["audits".into()],
            scope: None,
            subjects: vec![],
            ttl_days: 1,
            rotate_before_days: None,
            output_path: path.clone(),
            group: None,
            mode: None,
        }],
    };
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
}

#[cfg(all(target_os = "linux", feature = "brick-audit"))]
mod linux {
    use std::{
        fs::{self, File, OpenOptions},
        io::Write,
        os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        path::{Path, PathBuf},
        process::{Command, Stdio},
        time::Duration,
    };

    use nexus_core::NexusConfig;
    use nexus_server::{
        db::{MemoryStore, NexusStore, PgStore, Token},
        reconcile::{ManagedTokenSpec, ReconcileSpec, reconcile},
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

    fn named(name: &str, path: PathBuf) -> ManagedTokenSpec {
        let mut token = spec(path).tokens.remove(0);
        token.name = name.into();
        token
    }

    async fn rows(store: &dyn NexusStore) -> Vec<Token> {
        store
            .begin_token_reconciliation()
            .await
            .unwrap()
            .pending_managed_tokens()
            .await
            .unwrap()
    }

    async fn group_grant_withdrawal(store: &dyn NexusStore, widen_in_place: bool) {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().canonicalize().unwrap().join("token");
        let config = NexusConfig::default();
        let mut alpha = named("alpha", path.clone());
        if !widen_in_place {
            alpha.mode = Some("0440".into());
        }
        let mut declarations = ReconcileSpec {
            tokens: vec![alpha],
        };
        let summary = reconcile(store, &config, &declarations).await.unwrap();
        assert_eq!(summary.minted, 1);
        let old = rows(store).await.pop().unwrap();
        let bearer = fs::read(&path).unwrap();
        let gid = Some(i64::from(rustix::process::getegid().as_raw()));
        assert_eq!(
            old.managed_reader_gid,
            if widen_in_place { None } else { gid }
        );

        if widen_in_place {
            declarations.tokens[0].mode = Some("0440".into());
            let summary = reconcile(store, &config, &declarations).await.unwrap();
            assert_eq!((summary.minted, summary.kept, summary.revoked), (0, 1, 0));
            assert!(fs::read(&path).unwrap() == bearer);
            assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o440);
            let current = store.token(&old.id).await.unwrap().unwrap();
            assert_eq!(current.managed_reader_gid, gid);
        }

        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        declarations.tokens[0].mode = Some("0400".into());
        let summary = reconcile(store, &config, &declarations).await.unwrap();
        assert_eq!((summary.minted, summary.kept, summary.revoked), (1, 0, 1));
        let new = rows(store).await.pop().unwrap();
        assert_ne!(new.id, old.id);
        assert_eq!(new.managed_reader_gid, None);
        assert!(fs::read(&path).unwrap() != bearer);
        let retired = store.token(&old.id).await.unwrap().unwrap();
        assert!(retired.revoked_at.is_some());
    }

    #[tokio::test]
    async fn workload_rotates_withdrawn_group_grants_after_manual_chmod() {
        for widen_in_place in [false, true] {
            group_grant_withdrawal(&MemoryStore::default(), widen_in_place).await;
        }
    }

    #[tokio::test]
    async fn workload_revokes_withdrawn_group_grant_when_old_parent_is_missing() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let store = MemoryStore::default();
        let config = NexusConfig::default();
        let mut alpha = named("alpha", root.join("old/token"));
        alpha.mode = Some("0440".into());
        let mut declarations = ReconcileSpec {
            tokens: vec![alpha],
        };
        reconcile(&store, &config, &declarations).await.unwrap();
        let old = rows(&store).await.pop().unwrap();

        fs::rename(root.join("old"), root.join("renamed")).unwrap();
        let blocked = root.join("blocked");
        fs::write(&blocked, b"unmanaged").unwrap();
        declarations.tokens[0].output_path = blocked;
        declarations.tokens[0].mode = Some("0400".into());
        let error = reconcile(&store, &config, &declarations).await.unwrap_err();
        assert!(format!("{error:#}").contains("refusing to overwrite unmanaged file"));
        let retired = store.token(&old.id).await.unwrap().unwrap();
        assert!(retired.revoked_at.is_some());
    }

    #[tokio::test]
    async fn workload_rejects_reserved_output_path_components() {
        for path in [
            "/var/lib/nexus/tokens/.nexus-reconcile.lock",
            "/var/lib/nexus/tokens/.nexus-token-abc.tmp",
            "/var/lib/nexus/tokens/.nexus-reconcile.lock/credential",
            "/var/lib/nexus/tokens/.nexus-token-abc.tmp/credential",
        ] {
            let error = reconcile(
                &MemoryStore::default(),
                &NexusConfig::default(),
                &spec(path.into()),
            )
            .await
            .unwrap_err();
            assert!(
                format!("{error:#}").contains("reserved Nexus internal filename"),
                "{path}: {error:#}"
            );
        }
    }

    #[tokio::test]
    async fn workload_accepts_credentials_at_the_size_limit() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().canonicalize().unwrap().join("new/token");
        let store = MemoryStore::default();
        let spec = spec(path.clone());
        let mut config = NexusConfig::default();
        config.site.token_prefix = "x".repeat(4020);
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
            let lock = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(root.join(".nexus-reconcile.lock"))
                .unwrap();
            flock(&lock, FlockOperation::LockExclusive).unwrap();
            let mut pass = std::pin::pin!(reconcile(&store, &config, &declarations));
            assert!(
                timeout(Duration::from_millis(100), &mut pass)
                    .await
                    .is_err()
            );
            assert_eq!(path.exists(), should_exist);
            drop(lock);
            timeout(Duration::from_secs(5), pass)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(path.exists(), !should_exist);
        }
    }

    #[tokio::test]
    async fn workload_parent_lock_budget_is_shared_across_the_pass() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let contended = root.join("contended");
        let exposed = contended.join("alpha");
        let healthy = root.join("healthy/token");
        let store = MemoryStore::default();
        let config = NexusConfig::default();
        let mut declarations = ReconcileSpec {
            tokens: vec![named("alpha", exposed.clone())],
        };
        reconcile(&store, &config, &declarations).await.unwrap();
        let old = rows(&store).await.pop().unwrap();
        let bearer = fs::read(&exposed).unwrap();
        fs::set_permissions(&exposed, fs::Permissions::from_mode(0o644)).unwrap();
        let inode = fs::metadata(&exposed).unwrap().ino();

        let lock = OpenOptions::new()
            .write(true)
            .open(contended.join(".nexus-reconcile.lock"))
            .unwrap();
        flock(&lock, FlockOperation::LockExclusive).unwrap();
        let blocked = ["alpha", "bravo", "charlie", "delta"];
        declarations.tokens.extend(
            blocked[1..]
                .iter()
                .map(|name| named(name, contended.join(name))),
        );
        declarations.tokens.push(named("healthy", healthy.clone()));

        let started = tokio::time::Instant::now();
        let error = timeout(
            Duration::from_secs(9),
            reconcile(&store, &config, &declarations),
        )
        .await
        .expect("shared directory lock budget exceeded")
        .unwrap_err()
        .to_string();
        assert!(started.elapsed() < Duration::from_secs(9));
        for name in blocked {
            assert!(
                error.contains(&format!(
                    "reconcile workload token {name}: timed out waiting for credential directory lock"
                )),
                "{error}"
            );
        }
        let revoked = store.token(&old.id).await.unwrap().unwrap();
        assert!(revoked.revoked_at.is_some() && revoked.managed_cleaned_at.is_none());
        let metadata = fs::metadata(&exposed).unwrap();
        assert_eq!(metadata.ino(), inode);
        assert_eq!(metadata.mode() & 0o777, 0o644);
        assert!(fs::read(&exposed).unwrap() == bearer);
        assert_eq!(fs::read_dir(&contended).unwrap().count(), 2);
        let active: Vec<_> = rows(&store)
            .await
            .into_iter()
            .filter(|row| row.revoked_at.is_none())
            .collect();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].managed_name.as_deref(), Some("healthy"));
        assert!(fs::metadata(healthy).unwrap().len() > 0);
        drop(lock);
    }

    #[tokio::test]
    #[ignore = "requires CAP_CHOWN and no DAC override (e.g. a mapped user namespace)"]
    async fn workload_revokes_foreign_unreadable_credentials_only_at_the_declared_path() {
        assert_foreign_unsafe_revocation(false).await;
    }

    #[tokio::test]
    #[ignore = "requires CAP_CHOWN (e.g. a mapped user namespace)"]
    async fn workload_revokes_foreign_hardlinked_credentials_only_at_the_declared_path() {
        assert_foreign_unsafe_revocation(true).await;
    }

    async fn assert_foreign_unsafe_revocation(hardlinked: bool) {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().canonicalize().unwrap().join("token");
        let store = MemoryStore::default();
        let config = NexusConfig::default();
        let mut declarations = spec(path.clone());
        reconcile(&store, &config, &declarations).await.unwrap();

        let mut session = store.begin_token_reconciliation().await.unwrap();
        let original = session
            .pending_managed_tokens()
            .await
            .unwrap()
            .pop()
            .unwrap();
        let mut duplicate = original.clone();
        duplicate.id = "1".repeat(32);
        session
            .create_managed_token(duplicate.clone())
            .await
            .unwrap();
        let mut other_path = original.clone();
        other_path.id = "2".repeat(32);
        other_path.managed_output_path = root.path().join("different").to_str().map(str::to_owned);
        session
            .create_managed_token(other_path.clone())
            .await
            .unwrap();
        drop(session);

        let file = File::open(&path).unwrap();
        let foreign = rustix::process::Uid::from_raw(rustix::process::geteuid().as_raw() + 1);
        let link = root.path().join("hardlink");
        let original_bytes = fs::read(&path).unwrap();
        if hardlinked {
            fs::hard_link(&path, &link).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
        } else {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        }
        rustix::fs::fchown(&file, Some(foreign), None).unwrap();
        if !hardlinked {
            assert_eq!(
                File::open(&path).unwrap_err().kind(),
                std::io::ErrorKind::PermissionDenied
            );
        }
        let mut unrelated = declarations.tokens[0].clone();
        unrelated.name = "unrelated".into();
        unrelated.output_path = root.path().join("unrelated");
        declarations.tokens.push(unrelated.clone());

        let error = reconcile(&store, &config, &declarations).await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("revoked active managed credentials")
        );
        for id in [&original.id, &duplicate.id] {
            let row = store.token(id).await.unwrap().unwrap();
            assert!(row.revoked_at.is_some() && row.managed_cleaned_at.is_none());
        }
        assert!(
            store
                .token(&other_path.id)
                .await
                .unwrap()
                .unwrap()
                .revoked_at
                .is_none()
        );
        assert!(unrelated.output_path.is_file());
        let error = reconcile(&store, &config, &declarations).await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("preserving unsafe foreign-owned retired")
        );
        let stat = fs::metadata(&path).unwrap();
        assert_eq!(stat.ino(), file.metadata().unwrap().ino());
        assert_eq!(stat.uid(), foreign.as_raw());
        if hardlinked {
            assert_eq!(stat.nlink(), 2);
            assert_eq!(stat.ino(), fs::metadata(&link).unwrap().ino());
            assert!(fs::read(&path).unwrap() == original_bytes);
        }
        assert!(
            store
                .token(&original.id)
                .await
                .unwrap()
                .unwrap()
                .managed_cleaned_at
                .is_none()
        );
    }

    #[tokio::test]
    #[ignore = "requires CAP_CHOWN (e.g. a mapped user namespace)"]
    async fn workload_revokes_foreign_unmanaged_credentials_only_at_the_declared_path() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let path = root.join("token");
        let mut declarations = spec(path.clone());
        let unrelated_path = root.join("unrelated");
        let mut unrelated = spec(unrelated_path.clone()).tokens.remove(0);
        unrelated.name = "unrelated".into();
        declarations.tokens.push(unrelated);
        let store = MemoryStore::default();
        let config = NexusConfig::default();
        reconcile(&store, &config, &declarations).await.unwrap();

        let mut session = store.begin_token_reconciliation().await.unwrap();
        let rows = session.pending_managed_tokens().await.unwrap();
        let original = rows
            .iter()
            .find(|row| row.managed_name.as_deref() == Some("processor"))
            .unwrap();
        let unrelated = rows
            .iter()
            .find(|row| row.managed_name.as_deref() == Some("unrelated"))
            .unwrap();
        let mut other_path = original.clone();
        other_path.id = "2".repeat(32);
        other_path.managed_output_path = root.join("different").to_str().map(str::to_owned);
        session
            .create_managed_token(other_path.clone())
            .await
            .unwrap();
        drop(session);

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let truncated = &fs::read(&path).unwrap()[..10];
        fs::write(&path, truncated).unwrap();
        let file = File::open(&path).unwrap();
        let foreign = rustix::process::Uid::from_raw(rustix::process::geteuid().as_raw() + 1);
        rustix::fs::fchown(&file, Some(foreign), None).unwrap();

        let error = reconcile(&store, &config, &declarations).await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("refusing to overwrite foreign-owned unmanaged file")
        );
        let revoked = store.token(&original.id).await.unwrap().unwrap();
        assert!(revoked.revoked_at.is_some() && revoked.managed_cleaned_at.is_none());
        for id in [&other_path.id, &unrelated.id] {
            assert!(store.token(id).await.unwrap().unwrap().revoked_at.is_none());
        }
        assert_eq!(fs::read(&path).unwrap(), truncated);
        let stat = fs::metadata(&path).unwrap();
        assert_eq!(stat.ino(), file.metadata().unwrap().ino());
        assert_eq!(stat.uid(), foreign.as_raw());
    }

    #[tokio::test]
    async fn workload_revokes_at_an_unsafe_parent_without_touching_its_files() {
        check_exposed_bearer_in_parent(0o777, false).await;
    }

    #[tokio::test]
    async fn workload_revokes_at_an_unreadable_writable_parent() {
        for mode in [0o333, 0o377] {
            check_exposed_bearer_in_parent(mode, false).await;
            check_exposed_bearer_in_parent(mode, true).await;
        }
    }

    #[tokio::test]
    async fn workload_audits_bearer_through_search_only_parent() {
        check_exposed_bearer_in_parent(0o111, false).await;
        check_exposed_bearer_in_parent(0o111, true).await;
    }

    #[tokio::test]
    async fn workload_revokes_when_only_group_or_other_can_search() {
        for mode in [0o411, 0o611, 0o011, 0o055] {
            check_exposed_bearer_in_parent(mode, false).await;
        }
        check_exposed_bearer_in_parent(0o411, true).await;
    }

    async fn check_exposed_bearer_in_parent(mode: u32, ancestor: bool) {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let dir_a = root.join("dir_a");
        let alpha = dir_a.join(if ancestor { "nested/token" } else { "token" });
        let bravo = root.join("dir_b/token");
        let declarations = ReconcileSpec {
            tokens: vec![named("alpha", alpha.clone()), named("bravo", bravo.clone())],
        };
        let store = MemoryStore::default();
        let config = NexusConfig::default();
        reconcile(&store, &config, &declarations).await.unwrap();
        let old = rows(&store).await;
        let alpha_bearer = fs::read(&alpha).unwrap();
        let bravo_bearer = fs::read(&bravo).unwrap();
        fs::set_permissions(&alpha, fs::Permissions::from_mode(0o644)).unwrap();
        let alpha_file = File::open(&alpha).unwrap();
        fs::set_permissions(&dir_a, fs::Permissions::from_mode(mode)).unwrap();
        if (mode & 0o100 == 0 && File::open(&alpha).is_ok())
            || (mode & 0o400 == 0 && fs::read_dir(&dir_a).is_ok())
        {
            fs::set_permissions(&dir_a, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(&alpha, fs::Permissions::from_mode(0o600)).unwrap();
            return; // DAC override would bypass the permission check.
        }
        let dir_before = fs::metadata(&dir_a).unwrap();
        let file_before = alpha_file.metadata().unwrap();

        let result = reconcile(&store, &config, &declarations).await;
        let dir_after = fs::metadata(&dir_a);
        let file_after = alpha_file.metadata();
        fs::set_permissions(&dir_a, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(fs::metadata(&alpha).unwrap().ino(), file_before.ino());
        let error = result.unwrap_err().to_string();
        let reason = match (mode, ancestor) {
            (0o111, _) => "open credential output directory without following symlinks",
            (_, true) => "credential output ancestor directory is writable by untrusted users",
            _ => {
                "credential output directory must be owned by Nexus and not group- or world-writable"
            }
        };
        assert!(error.contains(&format!("reconcile workload token alpha: {reason}")));
        for row in old {
            let current = store.token(&row.id).await.unwrap().unwrap();
            assert_eq!(
                current.revoked_at.is_some(),
                row.managed_name.as_deref() == Some("alpha")
            );
            assert!(current.managed_cleaned_at.is_none());
        }
        for (after, before) in [(dir_after, dir_before), (file_after, file_before)] {
            let after = after.unwrap();
            assert_eq!(after.ino(), before.ino());
            assert_eq!(after.mode(), before.mode());
            assert_eq!(after.modified().unwrap(), before.modified().unwrap());
        }
        assert!(fs::read(&alpha).unwrap() == alpha_bearer);
        assert!(fs::read(&bravo).unwrap() == bravo_bearer);

        fs::set_permissions(&alpha, fs::Permissions::from_mode(0o600)).unwrap();
        let pass = reconcile(&store, &config, &declarations).await.unwrap();
        assert_eq!((pass.minted, pass.kept), (1, 1));
        assert!(fs::read(&alpha).unwrap() != alpha_bearer);
        assert!(fs::read(&bravo).unwrap() == bravo_bearer);
    }

    #[tokio::test]
    async fn workload_lock_error_revokes_exposed_bearer_without_replacing_it() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().canonicalize().unwrap();
        let path = directory.join("token");
        let lock = directory.join(".nexus-reconcile.lock");
        let declarations = ReconcileSpec {
            tokens: vec![named("alpha", path.clone())],
        };
        let store = MemoryStore::default();
        let config = NexusConfig::default();
        reconcile(&store, &config, &declarations).await.unwrap();
        let old = rows(&store).await.pop().unwrap();
        let bearer = fs::read(&path).unwrap();
        let inode = fs::metadata(&path).unwrap().ino();
        let lock_inode = fs::metadata(&lock).unwrap().ino();
        fs::set_permissions(&lock, fs::Permissions::from_mode(0o400)).unwrap();
        if OpenOptions::new().write(true).open(&lock).is_ok() {
            fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
            return; // DAC override would bypass the permission check.
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        let result = reconcile(&store, &config, &declarations).await;
        let file_after = fs::metadata(&path);
        let lock_after = fs::metadata(&lock);
        fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("reconcile workload token alpha: open credential directory lock")
        );
        let revoked = store.token(&old.id).await.unwrap().unwrap();
        assert!(revoked.revoked_at.is_some() && revoked.managed_cleaned_at.is_none());
        for (after, ino, mode) in [(file_after, inode, 0o644), (lock_after, lock_inode, 0o400)] {
            let after = after.unwrap();
            assert_eq!((after.ino(), after.mode() & 0o777), (ino, mode));
        }
        assert!(fs::read(&path).unwrap() == bearer);

        assert_eq!(
            reconcile(&store, &config, &declarations)
                .await
                .unwrap()
                .minted,
            1
        );
        assert!(fs::read(&path).unwrap() != bearer);
    }

    #[tokio::test]
    async fn workload_move_reports_unsafe_old_path_cleanup_in_first_pass() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let dir = root.join("old");
        let p1 = dir.join("token");
        let p2 = root.join("new/token");
        let mut declarations = ReconcileSpec {
            tokens: vec![named("alpha", p1.clone())],
        };
        let store = MemoryStore::default();
        let config = NexusConfig::default();
        reconcile(&store, &config, &declarations).await.unwrap();
        let old = rows(&store).await.pop().unwrap();
        let bearer = fs::read(&p1).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
        let before = fs::metadata(&dir).unwrap();
        let token_before = fs::metadata(&p1).unwrap();
        declarations.tokens[0].output_path = p2.clone();

        let result = reconcile(&store, &config, &declarations).await;
        let after = fs::metadata(&dir);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let error = result.unwrap_err().to_string();
        assert!(
            error.starts_with("clean retired workload token alpha: credential output directory")
        );
        let revoked = store.token(&old.id).await.unwrap().unwrap();
        assert!(revoked.revoked_at.is_some() && revoked.managed_cleaned_at.is_none());
        assert!(rows(&store).await.iter().any(|row| {
            row.id != old.id
                && row.revoked_at.is_none()
                && row.managed_output_path.as_deref() == p2.to_str()
        }));
        assert!(fs::read(&p2).unwrap() != bearer);
        assert!(fs::read(&p1).unwrap() == bearer);
        for (after, before) in [
            (after.unwrap(), before),
            (fs::metadata(&p1).unwrap(), token_before),
        ] {
            assert_eq!((after.ino(), after.mode()), (before.ino(), before.mode()));
            assert_eq!(after.modified().unwrap(), before.modified().unwrap());
        }
    }

    #[tokio::test]
    async fn workload_withdrawn_grant_cleans_or_reports_old_path_on_first_pass() {
        for (missing, ancestor) in [(false, false), (false, true), (true, false), (true, true)] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().canonicalize().unwrap();
            let old_dir = root.join("old");
            let parent = old_dir.join("nested");
            let p1 = parent.join("token");
            let new_dir = root.join("new");
            fs::create_dir(&new_dir).unwrap();
            fs::set_permissions(&new_dir, fs::Permissions::from_mode(0o700)).unwrap();
            let p2 = new_dir.join("token");
            let mut declarations = spec(p1.clone());
            declarations.tokens[0].mode = Some("0440".into());
            let store = MemoryStore::default();
            let config = NexusConfig::default();
            reconcile(&store, &config, &declarations).await.unwrap();
            let old = rows(&store).await.pop().unwrap();
            assert!(old.managed_reader_gid.is_some());
            let blocked = if ancestor { &old_dir } else { &parent };
            if missing {
                fs::remove_file(&p1).unwrap();
                if ancestor {
                    fs::remove_dir_all(&parent).unwrap();
                }
            } else {
                fs::set_permissions(blocked, fs::Permissions::from_mode(0o000)).unwrap();
                if fs::metadata(&p1).is_ok() {
                    fs::set_permissions(blocked, fs::Permissions::from_mode(0o700)).unwrap();
                    continue; // DAC override prevents exercising an inspection failure.
                }
            }
            declarations.tokens[0].mode = Some("0400".into());
            declarations.tokens[0].output_path = p2.clone();

            let result = reconcile(&store, &config, &declarations).await;
            if missing {
                let summary = result.unwrap();
                assert_eq!((summary.minted, summary.revoked), (1, 1));
            } else {
                fs::set_permissions(blocked, fs::Permissions::from_mode(0o700)).unwrap();
                let error = result.unwrap_err().to_string();
                assert!(
                    error.starts_with("clean retired workload token processor"),
                    "{error}"
                );
                assert!(
                    error.contains(&rustix::io::Errno::ACCESS.to_string()),
                    "{error}"
                );
                assert!(p1.is_file());
            }
            let retired = store.token(&old.id).await.unwrap().unwrap();
            assert!(retired.revoked_at.is_some());
            assert_eq!(retired.managed_cleaned_at.is_some(), missing);
            assert!(rows(&store).await.iter().any(|row| {
                row.id != old.id
                    && row.revoked_at.is_none()
                    && row.managed_output_path.as_deref() == p2.to_str()
            }));
            assert_eq!(fs::metadata(&p2).unwrap().mode() & 0o777, 0o400);
            assert_eq!(fs::metadata(&new_dir).unwrap().mode() & 0o777, 0o700);
        }
    }

    #[tokio::test]
    async fn workload_preserves_incumbent_during_a_blocked_stricter_handoff() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let p1 = root.join("p1");
        let mut alpha = named("alpha", p1.clone());
        alpha.mode = Some("0440".into());
        let mut declarations = ReconcileSpec {
            tokens: vec![alpha],
        };
        let store = MemoryStore::default();
        let config = NexusConfig::default();
        reconcile(&store, &config, &declarations).await.unwrap();
        let incumbent = rows(&store).await.pop().unwrap();
        let bearer = fs::read(&p1).unwrap();
        let inode = fs::metadata(&p1).unwrap().ino();
        fs::write(root.join("blocked"), "").unwrap();
        declarations.tokens[0].output_path = root.join("blocked/p2");
        declarations.tokens.push(named("bravo", p1.clone()));

        for _ in 0..2 {
            let error = reconcile(&store, &config, &declarations).await.unwrap_err();
            let error = error.to_string();
            assert!(error.contains("reconcile workload token alpha:"));
            assert!(error.contains("reconcile workload token bravo: refusing to overwrite"));
            let current = rows(&store).await;
            assert_eq!(current.len(), 1);
            assert_eq!(current[0].id, incumbent.id);
            assert!(current[0].revoked_at.is_none());
            let stat = fs::metadata(&p1).unwrap();
            assert_eq!((stat.ino(), stat.mode() & 0o777), (inode, 0o440));
            assert!(fs::read(&p1).unwrap() == bearer);
        }
    }

    #[tokio::test]
    async fn workload_failed_move_revokes_only_withdrawn_upload_grants() {
        type Configure = fn(&mut NexusConfig, &mut ManagedTokenSpec, bool);
        let cases: &[(&str, bool, Configure)] = &[
            #[cfg(feature = "brick-dandi")]
            ("remove track", true, |_, token, after| {
                if !after {
                    token.tracks.push("reviews".into());
                }
            }),
            ("restrict subjects", true, |_, token, after| {
                if after {
                    token.subjects.push("000123".into());
                }
            }),
            ("remove subject", true, |_, token, after| {
                token.subjects.push("000123".into());
                if !after {
                    token.subjects.push("000456".into());
                }
            }),
            ("change upload scope", true, |config, _, after| {
                if after {
                    config.auth.upload_scope = "audits:write".into();
                }
            }),
            #[cfg(feature = "brick-dandi")]
            ("add track", false, |_, token, after| {
                if after {
                    token.tracks.push("reviews".into());
                }
            }),
            ("unrestrict subjects", false, |_, token, after| {
                if !after {
                    token.subjects.push("000123".into());
                }
            }),
            ("rotate by TTL", false, |_, token, after| {
                token.ttl_days = if after { 1 } else { 2 };
            }),
        ];
        for &(case, withdrawn, configure) in cases {
            let root = tempfile::tempdir().unwrap();
            let root = root.path().canonicalize().unwrap();
            let p1 = root.join("p1");
            let store = MemoryStore::default();
            let mut config = NexusConfig::default();
            let mut initial = spec(p1.clone());
            let mut replacement = spec(root.join("blocked/p2"));
            configure(&mut config, &mut initial.tokens[0], false);
            reconcile(&store, &config, &initial).await.unwrap();
            let incumbent = rows(&store).await.pop().unwrap();
            let bearer = fs::read(&p1).unwrap();
            let before = fs::metadata(&p1).unwrap();
            fs::write(root.join("blocked"), "").unwrap();
            configure(&mut config, &mut replacement.tokens[0], true);

            let error = reconcile(&store, &config, &replacement).await.unwrap_err();
            assert!(
                error
                    .to_string()
                    .starts_with("reconcile workload token processor:"),
                "{case}: {error:#}"
            );
            let row = store.token(&incumbent.id).await.unwrap().unwrap();
            assert_eq!(row.revoked_at.is_some(), withdrawn, "{case}");
            assert_eq!(row.managed_cleaned_at.is_some(), withdrawn, "{case}");
            if withdrawn {
                assert_eq!(
                    fs::symlink_metadata(&p1).unwrap_err().kind(),
                    std::io::ErrorKind::NotFound,
                    "{case}"
                );
            } else {
                let after = fs::metadata(&p1).unwrap();
                assert_eq!((after.ino(), after.mode()), (before.ino(), before.mode()));
                assert!(fs::read(&p1).unwrap() == bearer, "{case}");
            }
        }
    }

    #[tokio::test]
    async fn workload_rotates_group_writable_credentials_for_the_authorized_group() {
        let root = tempfile::tempdir().unwrap();
        let p1 = root.path().canonicalize().unwrap().join("p1");
        let mut alpha = named("alpha", p1.clone());
        alpha.mode = Some("0440".into());
        let declarations = ReconcileSpec {
            tokens: vec![alpha],
        };
        let store = MemoryStore::default();
        let config = NexusConfig::default();
        reconcile(&store, &config, &declarations).await.unwrap();
        let old = rows(&store).await.pop().unwrap();
        let bearer = fs::read(&p1).unwrap();
        let old_file = File::open(&p1).unwrap();
        let before = old_file.metadata().unwrap();
        fs::set_permissions(&p1, fs::Permissions::from_mode(0o660)).unwrap();

        let summary = reconcile(&store, &config, &declarations).await.unwrap();
        assert_eq!((summary.minted, summary.revoked), (1, 1));
        let current = rows(&store).await;
        assert_eq!(current.len(), 1);
        assert_ne!(current[0].id, old.id);
        assert!(current[0].revoked_at.is_none());
        let revoked = store.token(&old.id).await.unwrap().unwrap();
        assert!(revoked.revoked_at.is_some());
        let after = fs::metadata(&p1).unwrap();
        assert_ne!(after.ino(), before.ino());
        assert_eq!((after.gid(), after.mode() & 0o777), (before.gid(), 0o440));
        assert_ne!(fs::read(&p1).unwrap(), bearer);
    }

    #[tokio::test]
    async fn workload_cleans_exposed_crash_staging_even_when_cutover_is_blocked() {
        for moving in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let root = root.path().canonicalize().unwrap();
            let p1 = root.join("p1");
            let mut alpha = named("alpha", p1.clone());
            alpha.mode = Some("0440".into());
            let mut declarations = ReconcileSpec {
                tokens: vec![alpha],
            };
            let store = MemoryStore::default();
            let config = NexusConfig::default();
            reconcile(&store, &config, &declarations).await.unwrap();
            let old = rows(&store).await.pop().unwrap();
            let staging = root.join(format!(".nexus-token-{}.tmp", old.id));
            fs::rename(&p1, &staging).unwrap();
            assert_eq!(fs::metadata(&staging).unwrap().mode() & 0o777, 0o440);
            let mut unmanaged = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&p1)
                .unwrap();
            unmanaged.write_all(b"unmanaged").unwrap();
            let before = unmanaged.metadata().unwrap();
            declarations.tokens[0].mode = Some("0400".into());
            if moving {
                fs::write(root.join("blocked"), "").unwrap();
                declarations.tokens[0].output_path = root.join("blocked/p2");
            }

            let error = reconcile(&store, &config, &declarations).await.unwrap_err();
            assert!(
                error
                    .to_string()
                    .starts_with("reconcile workload token alpha:")
            );
            let current = store.token(&old.id).await.unwrap().unwrap();
            assert!(current.revoked_at.is_some() && current.managed_cleaned_at.is_some());
            assert_eq!(
                fs::symlink_metadata(&staging).unwrap_err().kind(),
                std::io::ErrorKind::NotFound
            );
            assert_eq!(fs::read(&p1).unwrap(), b"unmanaged");
            let after = fs::metadata(&p1).unwrap();
            assert_eq!((after.ino(), after.mode()), (before.ino(), before.mode()));
        }
    }

    #[tokio::test]
    async fn workload_cleans_verified_output_beside_nonmatching_exposed_staging() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let p1 = root.join("p1");
        let p2 = root.join("p2");
        let store = MemoryStore::default();
        let config = NexusConfig::default();
        let mut declarations = ReconcileSpec {
            tokens: vec![named("alpha", p1.clone())],
        };
        reconcile(&store, &config, &declarations).await.unwrap();
        let old = rows(&store).await.pop().unwrap();
        assert_eq!(fs::metadata(&p1).unwrap().mode() & 0o777, 0o400);
        let staging = root.join(format!(".nexus-token-{}.tmp", old.id));
        fs::write(&staging, b"not the retired bearer").unwrap();
        fs::set_permissions(&staging, fs::Permissions::from_mode(0o644)).unwrap();

        declarations.tokens[0].output_path = p2.clone();
        let summary = reconcile(&store, &config, &declarations).await.unwrap();
        assert_eq!((summary.minted, summary.kept, summary.revoked), (1, 0, 1));
        assert!(p2.is_file());
        assert_eq!(
            fs::symlink_metadata(&p1).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        assert_eq!(fs::read(&staging).unwrap(), b"not the retired bearer");
        let retired = store.token(&old.id).await.unwrap().unwrap();
        assert!(retired.revoked_at.is_some() && retired.managed_cleaned_at.is_some());
    }

    #[tokio::test]
    async fn workload_cleans_private_staging_beside_an_exposed_blocking_output() {
        for (mode, hardlinked, expected_error) in [
            (0o644, false, "unmanaged file"),
            (0o400, true, "output is a hardlinked regular file"),
        ] {
            let root = tempfile::tempdir().unwrap();
            let root = root.path().canonicalize().unwrap();
            let p1 = root.join("p1");
            let declarations = ReconcileSpec {
                tokens: vec![named("alpha", p1.clone())],
            };
            let store = MemoryStore::default();
            let config = NexusConfig::default();
            reconcile(&store, &config, &declarations).await.unwrap();
            let old = rows(&store).await.pop().unwrap();
            let staging = root.join(format!(".nexus-token-{}.tmp", old.id));
            fs::rename(&p1, &staging).unwrap();
            fs::set_permissions(&staging, fs::Permissions::from_mode(0o400)).unwrap();
            fs::write(&p1, b"unmanaged").unwrap();
            fs::set_permissions(&p1, fs::Permissions::from_mode(mode)).unwrap();
            if hardlinked {
                fs::hard_link(&p1, root.join("alias")).unwrap();
            }
            let before = fs::metadata(&p1).unwrap();

            let error = reconcile(&store, &config, &declarations).await.unwrap_err();
            assert!(error.to_string().contains(expected_error), "{error:#}");
            let current = store.token(&old.id).await.unwrap().unwrap();
            assert!(current.revoked_at.is_some());
            assert_eq!(current.managed_cleaned_at.is_none(), hardlinked);
            assert_eq!(
                fs::symlink_metadata(&staging).unwrap_err().kind(),
                std::io::ErrorKind::NotFound
            );
            assert_eq!(fs::read(&p1).unwrap(), b"unmanaged");
            let after = fs::metadata(&p1).unwrap();
            assert_eq!(
                (after.ino(), after.mode(), after.nlink()),
                (before.ino(), before.mode(), before.nlink())
            );
        }
    }

    #[tokio::test]
    async fn workload_failed_move_audits_the_old_path_against_its_owner_policy() {
        for (mode, claimed) in [
            (0o400, false),
            (0o644, false),
            (0o440, false),
            (0o440, true),
        ] {
            let root = tempfile::tempdir().unwrap();
            let root = root.path().canonicalize().unwrap();
            let p1 = root.join("p1");
            let mut alpha = named("alpha", p1.clone());
            if mode == 0o440 {
                alpha.mode = Some("0440".into());
            }
            let mut declarations = ReconcileSpec {
                tokens: vec![alpha, named("unrelated", root.join("unrelated"))],
            };
            let store = MemoryStore::default();
            let config = NexusConfig::default();
            reconcile(&store, &config, &declarations).await.unwrap();
            let old = rows(&store).await;
            fs::set_permissions(&p1, fs::Permissions::from_mode(mode)).unwrap();
            fs::write(root.join("blocked"), "").unwrap();
            declarations.tokens[0].output_path = root.join("blocked/p2");
            declarations.tokens[0].mode = Some("0400".into());
            if claimed {
                let mut bravo = named("bravo", p1.clone());
                bravo.mode = Some("0440".into());
                declarations.tokens.insert(0, bravo);
            }

            let error = reconcile(&store, &config, &declarations).await.unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("reconcile workload token alpha:")
            );
            for row in old {
                let current = store.token(&row.id).await.unwrap().unwrap();
                let revoked = mode != 0o400 && row.managed_name.as_deref() == Some("alpha");
                assert_eq!(current.revoked_at.is_some(), revoked, "{mode:o}, {claimed}");
                assert_eq!(current.managed_cleaned_at.is_some(), revoked);
            }
            assert_eq!(p1.exists(), mode == 0o400 || claimed);
        }
    }

    #[tokio::test]
    async fn workload_revokes_owned_hardlinked_credentials_only_at_the_declared_path() {
        for mode in [0o400, 0o644] {
            let root = tempfile::tempdir().unwrap();
            let root = root.path().canonicalize().unwrap();
            let path = root.join("p1");
            let alias = root.join("alias");
            let declarations = ReconcileSpec {
                tokens: vec![
                    named("alpha", path.clone()),
                    named("unrelated", root.join("p2")),
                ],
            };
            let store = MemoryStore::default();
            let config = NexusConfig::default();
            reconcile(&store, &config, &declarations).await.unwrap();
            let old = rows(&store).await;
            let original = fs::read(&path).unwrap();
            let inode = fs::metadata(&path).unwrap().ino();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            fs::hard_link(&path, &alias).unwrap();

            let error = reconcile(&store, &config, &declarations).await.unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("output is a hardlinked regular file")
            );
            for row in old {
                let current = store.token(&row.id).await.unwrap().unwrap();
                assert_eq!(
                    current.revoked_at.is_some(),
                    row.managed_name.as_deref() == Some("alpha")
                );
                assert!(current.managed_cleaned_at.is_none());
            }
            for link in [&path, &alias] {
                let stat = fs::metadata(link).unwrap();
                assert_eq!(
                    (stat.ino(), stat.nlink(), stat.mode() & 0o777),
                    (inode, 2, mode)
                );
                assert!(fs::read(link).unwrap() == original);
            }
        }
    }

    #[tokio::test]
    async fn workload_unparseable_owned_output_revokes_only_if_exposed() {
        for mode in [0o400, 0o644] {
            let root = tempfile::tempdir().unwrap();
            let root = root.path().canonicalize().unwrap();
            let path = root.join("p1");
            let declarations = ReconcileSpec {
                tokens: vec![
                    named("alpha", path.clone()),
                    named("unrelated", root.join("p2")),
                ],
            };
            let store = MemoryStore::default();
            let config = NexusConfig::default();
            reconcile(&store, &config, &declarations).await.unwrap();
            let old = rows(&store).await;
            let bearer = fs::read_to_string(&path).unwrap();
            let unparseable = format!("{} trailing\n", bearer.trim_end());
            let inode = fs::metadata(&path).unwrap().ino();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            fs::write(&path, &unparseable).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();

            let error = reconcile(&store, &config, &declarations).await.unwrap_err();
            assert!(error.to_string().contains("unmanaged file"));
            for row in old {
                let current = store.token(&row.id).await.unwrap().unwrap();
                assert_eq!(
                    current.revoked_at.is_some(),
                    mode == 0o644 && row.managed_name.as_deref() == Some("alpha")
                );
                assert!(current.managed_cleaned_at.is_none());
            }
            let stat = fs::metadata(&path).unwrap();
            assert_eq!((stat.ino(), stat.mode() & 0o777), (inode, mode));
            assert!(fs::read_to_string(&path).unwrap() == unparseable);
        }
    }

    #[tokio::test]
    async fn workload_unreadable_output_revokes_only_if_exposed() {
        for mode in [0o004, 0o040, 0o000, 0o1000] {
            let root = tempfile::tempdir().unwrap();
            let root = root.path().canonicalize().unwrap();
            let p1 = root.join("p1");
            let declarations = ReconcileSpec {
                tokens: vec![
                    named("alpha", p1.clone()),
                    named("unrelated", root.join("unrelated")),
                ],
            };
            let store = MemoryStore::default();
            let config = NexusConfig::default();
            reconcile(&store, &config, &declarations).await.unwrap();
            let old = rows(&store).await;
            let inode = fs::metadata(&p1).unwrap().ino();
            fs::set_permissions(&p1, fs::Permissions::from_mode(mode)).unwrap();
            let opened = File::open(&p1);
            if opened.is_ok() {
                fs::set_permissions(&p1, fs::Permissions::from_mode(0o600)).unwrap();
                // A privileged runner with DAC override cannot exercise EACCES.
                return;
            }
            assert_eq!(
                opened.unwrap_err().kind(),
                std::io::ErrorKind::PermissionDenied
            );
            let result = reconcile(&store, &config, &declarations).await;
            let stat = fs::metadata(&p1).unwrap();
            fs::set_permissions(&p1, fs::Permissions::from_mode(0o600)).unwrap();
            let error = result.unwrap_err().to_string();
            assert!(error.contains("output is unreadable"));
            assert_eq!(error.contains("revoked active"), mode != 0);
            assert_eq!(stat.ino(), inode);
            assert_eq!(stat.mode() & 0o7777, mode);
            for row in old {
                let current = store.token(&row.id).await.unwrap().unwrap();
                assert_eq!(
                    current.revoked_at.is_some(),
                    mode != 0 && row.managed_name.as_deref() == Some("alpha")
                );
                assert!(current.managed_cleaned_at.is_none());
            }
        }
    }

    #[tokio::test]
    #[ignore = "requires CAP_CHOWN and no DAC override (e.g. a mapped user namespace)"]
    async fn workload_preserves_foreign_outputs_during_blocked_handoffs_and_swaps() {
        let foreign = rustix::process::Uid::from_raw(rustix::process::geteuid().as_raw() + 1);
        for swap in [false, true] {
            for reverse in [false, true] {
                for kind in ["unreadable", "hardlinked", "truncated", "matching"] {
                    let root = tempfile::tempdir().unwrap();
                    let root = root.path().canonicalize().unwrap();
                    let p1 = root.join("p1");
                    let p2 = root.join("p2");
                    let mut declarations = ReconcileSpec {
                        tokens: vec![
                            named("alpha", p1.clone()),
                            named("bravo", p2.clone()),
                            named("unrelated", root.join("unrelated")),
                        ],
                    };
                    let store = MemoryStore::default();
                    let config = NexusConfig::default();
                    reconcile(&store, &config, &declarations).await.unwrap();
                    let old = rows(&store).await;
                    let mode = if kind == "unreadable" { 0o400 } else { 0o644 };
                    fs::set_permissions(&p1, fs::Permissions::from_mode(mode)).unwrap();
                    if kind == "hardlinked" {
                        fs::hard_link(&p1, root.join("link")).unwrap();
                    } else if kind == "truncated" {
                        fs::write(&p1, b"").unwrap();
                    }
                    let file = File::open(&p1).unwrap();
                    let original = fs::read(&p1).unwrap();
                    rustix::fs::fchown(&file, Some(foreign), None).unwrap();
                    if kind == "unreadable" {
                        assert_eq!(
                            File::open(&p1).unwrap_err().kind(),
                            std::io::ErrorKind::PermissionDenied
                        );
                    }
                    declarations.tokens[0].output_path = if swap {
                        p2
                    } else {
                        fs::write(root.join("blocked"), "").unwrap();
                        root.join("blocked/p2")
                    };
                    declarations.tokens[1].output_path = p1.clone();
                    if reverse {
                        declarations.tokens.swap(0, 1);
                    }
                    for _ in 0..2 {
                        let error = reconcile(&store, &config, &declarations)
                            .await
                            .unwrap_err()
                            .to_string();
                        assert!(
                            error.contains("reconcile workload token bravo:"),
                            "{kind}: {error}"
                        );
                        assert!(!error.contains("cyclic workload"), "{kind}: {error}");
                        for row in &old {
                            let current = store.token(&row.id).await.unwrap().unwrap();
                            assert_eq!(current.managed_name, row.managed_name);
                            assert_eq!(
                                current.revoked_at.is_some(),
                                row.managed_name.as_deref() == Some("alpha"),
                                "{kind}, {swap}, {reverse}"
                            );
                            assert!(current.managed_cleaned_at.is_none());
                        }
                        let stat = fs::metadata(&p1).unwrap();
                        assert_eq!(stat.ino(), file.metadata().unwrap().ino());
                        assert_eq!(stat.uid(), foreign.as_raw());
                        assert_eq!(stat.mode() & 0o777, mode);
                        assert_eq!(stat.nlink(), if kind == "hardlinked" { 2 } else { 1 });
                        if kind != "unreadable" {
                            assert!(fs::read(&p1).unwrap() == original);
                        }
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn workload_world_exposure_breaks_handoff_cycle() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let p1 = root.join("p1");
        let p2 = root.join("p2");
        let mut declarations = spec(p1.clone());
        declarations.tokens[0].name = "alpha".into();
        let mut bravo = spec(p2.clone()).tokens.remove(0);
        bravo.name = "bravo".into();
        declarations.tokens.push(bravo);
        let store = MemoryStore::default();
        let config = NexusConfig::default();
        reconcile(&store, &config, &declarations).await.unwrap();

        fs::set_permissions(&p1, fs::Permissions::from_mode(0o644)).unwrap();
        declarations.tokens[0].output_path = p2;
        declarations.tokens[1].output_path = p1;
        let summary = reconcile(&store, &config, &declarations).await.unwrap();
        assert_eq!((summary.minted, summary.revoked), (2, 2));
    }

    async fn postgres() -> (String, PgStore) {
        let url = std::env::var("NEXUS_TEST_DATABASE_URL").unwrap();
        let store = PgStore::connect(&url).await.unwrap();
        store.migrate().await.unwrap();
        (url, store)
    }

    #[tokio::test]
    #[ignore = "requires a fresh disposable PostgreSQL database in NEXUS_TEST_DATABASE_URL"]
    async fn workload_postgres_lock_timeout_leaves_credentials_unchanged() {
        let (url, store1) = postgres().await;
        let store2 = PgStore::connect(&url)
            .await
            .unwrap()
            .with_reconcile_lock_timeout(Duration::from_millis(200));
        let root = tempfile::tempdir().unwrap();
        let path = root.path().canonicalize().unwrap().join("token");
        let config = NexusConfig::default();
        let mut declaration = spec(path.clone());
        declaration.tokens[0].ttl_days = 30;
        reconcile(&store1, &config, &declaration).await.unwrap();
        let credential = fs::read(&path).unwrap();
        let token_rows = || async {
            sqlx::query_scalar::<_, String>(
                "SELECT jsonb_agg(to_jsonb(t) ORDER BY id)::text FROM api_tokens t",
            )
            .fetch_one(&store1.pool)
            .await
            .unwrap()
        };
        let before = token_rows().await;

        let session = store1.begin_token_reconciliation().await.unwrap();
        declaration.tokens[0].ttl_days = 1;
        let error = timeout(
            Duration::from_secs(3),
            reconcile(&store2, &config, &declaration),
        )
        .await
        .expect("reconciliation did not return promptly")
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "timed out waiting for workload token reconciliation lock"
        );
        assert!(fs::read(&path).unwrap() == credential);
        assert!(token_rows().await == before);

        drop(session);
        let summary = reconcile(&store2, &config, &declaration).await.unwrap();
        assert_eq!((summary.minted, summary.revoked), (1, 1));
        assert!(fs::read(&path).unwrap() != credential);
    }

    #[tokio::test]
    #[ignore = "requires a fresh disposable PostgreSQL database in NEXUS_TEST_DATABASE_URL"]
    async fn workload_postgres_persists_group_grant_before_widening() {
        let (_, store) = postgres().await;
        group_grant_withdrawal(&store, true).await;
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
    async fn workload_revokes_only_exposed_credential_when_replacement_fails_before_rename() {
        let (url, store) = postgres().await;
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let path = root.join("token");
        reconcile(&store, &NexusConfig::default(), &spec(path.clone()))
            .await
            .unwrap();
        let original = fs::read(&path).unwrap();
        let id: String = sqlx::query_scalar("UPDATE api_tokens SET expires_at = $1 RETURNING id")
            .bind(nexus_core::now() + 3600)
            .fetch_one(&store.pool)
            .await
            .unwrap();

        for exposed in [false, true] {
            if exposed {
                fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            }
            let failed = traced_reconcile(
                &root,
                &path,
                &url,
                &[
                    "-e",
                    "trace=renameat",
                    "-e",
                    "inject=renameat:error=EIO:when=1",
                ],
            )
            .output()
            .unwrap();
            assert!(!failed.status.success());
            assert!(
                fs::read_to_string(root.join("syscalls"))
                    .unwrap()
                    .contains("EIO (Input/output error) (INJECTED)")
            );
            let row = store.token(&id).await.unwrap().unwrap();
            assert!(row.expires_at.unwrap() > nexus_core::now());
            assert_eq!(row.revoked_at.is_some(), exposed);
            assert_eq!(row.managed_cleaned_at.is_some(), exposed);
            if exposed {
                assert_eq!(
                    fs::metadata(&path).unwrap_err().kind(),
                    std::io::ErrorKind::NotFound
                );
            } else {
                assert!(fs::read(&path).unwrap() == original);
            }
        }
    }

    #[tokio::test]
    #[ignore = "requires CAP_CHOWN, strace, and a fresh disposable PostgreSQL database in NEXUS_TEST_DATABASE_URL"]
    async fn workload_revokes_foreign_credential_when_replacement_fails_before_rename() {
        let (url, store) = postgres().await;
        let root = tempfile::tempdir_in("/tmp").unwrap();
        let root = root.path().canonicalize().unwrap();
        let path = root.join("token");
        let declarations = spec(path.clone());
        let config = NexusConfig::default();
        reconcile(&store, &config, &declarations).await.unwrap();

        let mut session = store.begin_token_reconciliation().await.unwrap();
        let original = session
            .pending_managed_tokens()
            .await
            .unwrap()
            .pop()
            .unwrap();
        let mut other_path = original.clone();
        other_path.id = "2".repeat(32);
        other_path.managed_output_path = root.join("different").to_str().map(str::to_owned);
        session
            .create_managed_token(other_path.clone())
            .await
            .unwrap();
        drop(session);

        let original_bytes = fs::read(&path).unwrap();
        let file = File::open(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
        let foreign = rustix::process::Uid::from_raw(rustix::process::geteuid().as_raw() + 1);
        rustix::fs::fchown(&file, Some(foreign), None).unwrap();

        let failed = traced_reconcile(
            &root,
            &path,
            &url,
            &[
                "-e",
                "trace=renameat",
                "-e",
                "inject=renameat:error=EIO:when=1",
            ],
        )
        .output()
        .unwrap();
        assert!(!failed.status.success());
        assert!(
            fs::read_to_string(root.join("syscalls"))
                .unwrap()
                .contains("EIO (Input/output error) (INJECTED)")
        );
        assert!(fs::read(&path).unwrap() == original_bytes);
        assert_eq!(
            fs::metadata(&path).unwrap().ino(),
            file.metadata().unwrap().ino()
        );

        let mut session = store.begin_token_reconciliation().await.unwrap();
        let rows = session.pending_managed_tokens().await.unwrap();
        assert_eq!(rows.len(), 3);
        for row in rows {
            assert_eq!(row.revoked_at.is_none(), row.id == other_path.id);
            assert!(row.managed_cleaned_at.is_none());
        }
        drop(session);

        let recovered = reconcile(&store, &config, &declarations).await.unwrap();
        assert_eq!((recovered.minted, recovered.revoked), (1, 1));
        let mut session = store.begin_token_reconciliation().await.unwrap();
        let mut rows = session.pending_managed_tokens().await.unwrap();
        assert_eq!(rows.len(), 1);
        let recovered_id = rows.pop().unwrap().id;
        drop(session);
        let file = File::open(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
        rustix::fs::fchown(&file, Some(foreign), None).unwrap();

        let rotated = reconcile(&store, &config, &declarations).await.unwrap();
        assert_eq!((rotated.minted, rotated.revoked), (1, 1));
        let row = store.token(&recovered_id).await.unwrap().unwrap();
        assert!(row.revoked_at.is_some() && row.managed_cleaned_at.is_some());
    }

    #[tokio::test]
    #[ignore = "requires strace and a fresh disposable PostgreSQL database in NEXUS_TEST_DATABASE_URL"]
    async fn workload_retry_syncs_existing_ancestors() {
        let (url, _) = postgres().await;
        let root = tempfile::tempdir_in("/tmp").unwrap();
        let root = root.path().canonicalize().unwrap();
        let sub = root.join("sub");
        let path = sub.join("token");
        let before_rename =
            traced_reconcile(&root, &path, &url, &["-e", "inject=fsync:error=EIO:when=1"])
                .output()
                .unwrap();
        assert!(!before_rename.status.success() && !sub.exists());
        assert!(fs::read_dir(&root).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".tmp")
        }));

        let failed = traced_reconcile(
            &root,
            &path,
            &url,
            &[
                "-e",
                "trace=mkdirat,fsync",
                "-e",
                "inject=fsync:error=EIO:when=2",
            ],
        )
        .output()
        .unwrap();
        assert!(!failed.status.success() && sub.is_dir() && !path.exists());
        assert_eq!(fs::metadata(&sub).unwrap().mode() & 0o777, 0o711);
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
        assert!(synced(&root) < synced(root.parent().unwrap()), "{trace}");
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
                    .fetch_optional(&store.pool)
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
        .fetch_one(&store.pool)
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
