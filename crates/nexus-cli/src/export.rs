use crate::store;
use anyhow::{Context, Result, ensure};
use nexus_core::{NexusConfig, TrackConfig, TrackKind, canonical_json_bytes, sha256};
use nexus_server::{
    db::{Action, Credential, MemoryStore, NexusStore, Package, PublicationApproval, StoreError},
    export::render_static_site,
    web::App,
};
use std::{path::Path, sync::Arc};

fn store_error(err: StoreError) -> anyhow::Error {
    anyhow::anyhow!("export store: {err:?}")
}

pub(crate) async fn build(config: NexusConfig, input: &Path, out: &Path) -> Result<()> {
    store::valid_dir(input).with_context(|| format!("open store {}", input.display()))?;
    let store = Arc::new(MemoryStore::default());
    let app = App::new_static(store.clone(), config)?;
    let actor = Credential::principal("static-export");
    store
        .provision_principal(actor.principal_id, "static-export", actor.principal_id)
        .await
        .map_err(store_error)?;
    let now = nexus_core::now();
    for track in app
        .config()
        .tracks
        .iter()
        .filter(|track| track.enabled && track.kind != TrackKind::LiveFeed)
    {
        let dir = input.join(&track.id);
        if !store::exists(&dir)? {
            continue;
        }
        store::valid_dir(&dir)?;
        if let Some(spec) = track.audit_spec() {
            for path in store::optional_children(&dir.join("bundles"))? {
                let bundle = store::audit(&path, &spec)?;
                let id = bundle.id.clone();
                store
                    .put(actor, track, Package::Audit(bundle))
                    .await
                    .map_err(store_error)?;
                store
                    .moderate(
                        actor,
                        track,
                        &id,
                        Action::Publish,
                        now,
                        PublicationApproval::default(),
                    )
                    .await
                    .map_err(store_error)?;
            }
        } else {
            load_reviews(&store, actor, track, &dir, now)
                .await
                .with_context(|| format!("import track {}", track.id))?;
        }
    }
    let summary = render_static_site(&app, out).await?;
    println!(
        "Exported {} files across {} tracks to {}",
        summary.files_written,
        summary.tracks,
        out.display()
    );
    Ok(())
}

async fn load_reviews(
    memory: &MemoryStore,
    actor: Credential<'_>,
    track: &TrackConfig,
    dir: &Path,
    now: i64,
) -> Result<()> {
    if track.kind == TrackKind::Dandi {
        for file in store::json_files(&dir.join("dandisets"))? {
            memory
                .put_metadata(actor, track, store::metadata(&file)?)
                .await
                .map_err(store_error)?;
        }
    }
    let mut reviews = Vec::new();
    for path in store::reviews(&dir.join("reviews"))? {
        let bundle = path.load()?;
        reviews.push((bundle.id.clone(), bundle.review.dandiset.id.clone()));
        memory
            .put(actor, track, Package::Review(bundle))
            .await
            .map_err(store_error)?;
    }
    for file in store::json_files(&dir.join("feedback"))? {
        let (record, timers, doc) = store::feedback(&file, track.kind, now)?;
        for id in &record.subject.review_ids {
            ensure!(
                memory
                    .entry(track, id, false)
                    .await
                    .map_err(store_error)?
                    .is_some(),
                "{} references a review missing from the export store: {id}",
                file.display()
            );
        }
        memory
            .put_feedback(actor, track, record, timers, doc)
            .await
            .map_err(store_error)?;
    }
    for (id, subject) in reviews {
        let hash = memory
            .metadata(track, &subject, false)
            .await
            .map_err(store_error)?
            .map(|doc| canonical_json_bytes(&doc).map(|bytes| sha256(&bytes)))
            .transpose()?;
        memory
            .moderate(
                actor,
                track,
                &id,
                Action::Accept,
                now,
                PublicationApproval::default(),
            )
            .await
            .map_err(store_error)?;
        memory
            .moderate(
                actor,
                track,
                &id,
                Action::Publish,
                now,
                PublicationApproval {
                    dandiset_meta_sha256: hash.as_deref(),
                    ..Default::default()
                },
            )
            .await
            .map_err(store_error)
            .with_context(|| format!("publish {id}: review may have an active disclosure hold"))?;
    }
    Ok(())
}
