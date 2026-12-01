//! Static publication through the same public routes as the live server.

use crate::web::{App, FONTS, feeds, public_routes, schema_names};
use anyhow::{Context, ensure};
use axum::{Router, body::Body, http::Request};
use http_body_util::BodyExt;
use nexus_core::{TrackKind, bundle::valid_sha};
use std::{collections::BTreeMap, path::Path};
use tokio::fs;
use tower::ServiceExt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportSummary {
    pub files_written: usize,
    pub tracks: usize,
}

/// Render published records to a new or empty directory. If rendering fails,
/// discard the incomplete output; retry into another empty directory.
/// Mount the result at `site.public_origin` and serve extensionless artifact
/// files as downloads, not active documents.
pub async fn render_static_site(
    app: &App,
    out_dir: &std::path::Path,
) -> anyhow::Result<ExportSummary> {
    fs::create_dir_all(out_dir).await?;
    ensure!(
        !fs::symlink_metadata(out_dir).await?.is_symlink(),
        "export directory must not be a symlink"
    );
    ensure!(
        fs::read_dir(out_dir).await?.next_entry().await?.is_none(),
        "export directory is not empty"
    );

    let app = app.static_view();
    let router: Router = public_routes().with_state(app.clone());
    let mut paths = BTreeMap::new();
    for path in ["/", "/method"] {
        paths.insert(path.to_owned(), html_path(path));
    }
    for path in [
        "/style.css",
        "/favicon.svg",
        "/sitemap.xml",
        "/robots.txt",
        "/llms.txt",
        "/feed.xml",
    ] {
        paths.insert(path.to_owned(), path[1..].to_owned());
    }
    for (name, _) in FONTS {
        let path = format!("fonts/{name}");
        paths.insert(format!("/{path}"), path);
    }
    let mut tracks = 0;
    for track in app.config().tracks.iter().filter(|track| track.enabled) {
        tracks += 1;
        let root = format!("/{}", track.id);
        paths.insert(root.clone(), html_path(&root));
        let method = format!("{root}/method");
        paths.insert(method.clone(), html_path(&method));
        let mut resources = vec!["feed.xml".into(), "rss.xml".into()];
        if matches!(track.kind, TrackKind::Dandi | TrackKind::SubjectReview) {
            resources.extend(
                [
                    "data/results.tsv",
                    "data/results.spreadsheet.tsv",
                    "data/impact.json",
                ]
                .map(str::to_owned),
            );
            resources.extend(
                schema_names(track)
                    .into_iter()
                    .map(|name| format!("schema/{name}")),
            );
        }
        for resource in resources {
            let path = format!("{root}/{resource}");
            paths.insert(path.clone(), path[1..].to_owned());
        }
        let entries =
            app.store.entries(track, true, None).await.map_err(|err| {
                anyhow::anyhow!("list published entries for {}: {err:?}", track.id)
            })?;
        for path in feeds::subject_paths(track, &entries) {
            paths.insert(path.clone(), html_path(&path));
        }
        for entry in entries {
            ensure!(valid_sha(&entry.id), "invalid published record ID");
            let path = feeds::entry_path(track, &entry.id);
            paths.insert(path.clone(), html_path(&path));
            for name in ["citation.cff", "citation.bib"] {
                let path = format!("{path}/{name}");
                paths.insert(path.clone(), path[1..].to_owned());
            }
            for artifact in entry.document["files"].as_array().into_iter().flatten() {
                let sha = artifact["sha256"]
                    .as_str()
                    .filter(|sha| valid_sha(sha))
                    .context("invalid published artifact digest")?;
                let path = format!("{root}/artifacts/{sha}");
                paths.insert(path.clone(), path[1..].to_owned());
            }
        }
    }
    let mut files_written = paths.len();
    for (route, path) in paths {
        let response = router
            .clone()
            .oneshot(Request::builder().uri(&route).body(Body::empty())?)
            .await?;
        ensure!(
            response.status().is_success(),
            "export route {route} returned {}",
            response.status()
        );
        let bytes = response.into_body().collect().await?.to_bytes();
        write(out_dir, &path, &bytes).await?;
    }
    for (path, bytes) in [
        (".nojekyll", b"".as_slice()),
        (
            "fonts/OFL-IBMPlexMono.txt",
            include_bytes!("../../../assets/fonts/OFL-IBMPlexMono.txt"),
        ),
        (
            "fonts/OFL-SourceSerif4.txt",
            include_bytes!("../../../assets/fonts/OFL-SourceSerif4.txt"),
        ),
    ] {
        write(out_dir, path, bytes).await?;
        files_written += 1;
    }
    if let Some(cname) = &app.config().site.cname {
        write(out_dir, "CNAME", format!("{cname}\n").as_bytes()).await?;
        files_written += 1;
    }
    Ok(ExportSummary {
        files_written,
        tracks,
    })
}

fn html_path(route: &str) -> String {
    if route == "/" {
        "index.html".into()
    } else {
        format!("{}/index.html", &route[1..])
    }
}

async fn write(dir: &Path, path: &str, bytes: &[u8]) -> anyhow::Result<()> {
    ensure!(
        Path::new(path)
            .components()
            .all(|part| matches!(part, std::path::Component::Normal(_))),
        "invalid export path"
    );
    let path = dir.join(path);
    fs::create_dir_all(path.parent().context("export target has no parent")?).await?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .await
        .with_context(|| format!("create {}", path.display()))?;
    use tokio::io::AsyncWriteExt;
    file.write_all(bytes)
        .await
        .with_context(|| format!("write {}", path.display()))?;
    file.flush()
        .await
        .with_context(|| format!("flush {}", path.display()))?;
    Ok(())
}
