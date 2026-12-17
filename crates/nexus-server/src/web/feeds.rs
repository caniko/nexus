use super::{App, Error, Result, schema_names};
use crate::db::Entry;
use axum::{
    extract::{Path, State},
    http::header,
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Utc};
use nexus_core::{TrackConfig, TrackKind, bundle::valid_sha};
use std::{collections::BTreeSet, fmt::Write};

pub(crate) fn entry_path(track: &TrackConfig, id: &str) -> String {
    let collection = if track.kind == TrackKind::Audit {
        "bundles"
    } else {
        "reviews"
    };
    format!("/{}/{collection}/{id}", track.id)
}

pub(crate) fn subject_paths(track: &TrackConfig, entries: &[Entry]) -> BTreeSet<String> {
    entries
        .iter()
        .filter_map(|entry| entry.dandiset_id.as_deref())
        .flat_map(|id| {
            let subject = format!("/{}/subjects/{id}", track.id);
            let dandi =
                (track.kind == TrackKind::Dandi).then(|| format!("/{}/dandisets/{id}", track.id));
            [Some(subject), dandi].into_iter().flatten()
        })
        .collect()
}

pub(super) fn origin(app: &App) -> &str {
    app.config().site.public_origin.trim_end_matches('/')
}

pub(crate) fn entry_title(track: &TrackConfig, entry: &Entry) -> String {
    if track.kind == TrackKind::Audit {
        return entry.document["title"].as_str().unwrap_or(&entry.id).into();
    }
    let subject = entry.document["dandiset"]["name"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .or(entry.dandiset_id.as_deref())
        .unwrap_or(&entry.id);
    format!("{subject} — review")
}

pub(super) fn xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t'
            | '\n'
            | '\r'
            | '\u{20}'..='\u{d7ff}'
            | '\u{e000}'..='\u{fffd}'
            | '\u{10000}'..='\u{10ffff}' => out.push(c),
            _ => out.push('\u{fffd}'),
        }
    }
    out
}

fn document(mime: &'static str, text: String) -> Response {
    ([(header::CONTENT_TYPE, mime)], text).into_response()
}

const TEXT: &str = "text/plain; charset=utf-8";
const XML: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";

fn enabled(app: &App) -> impl Iterator<Item = &TrackConfig> {
    app.config().tracks.iter().filter(|track| track.enabled)
}

pub async fn sitemap(State(app): State<App>) -> Result<Response> {
    let mut paths = vec!["/".into(), "/method".into()];
    for track in enabled(&app) {
        paths.push(format!("/{}", track.id));
        paths.push(format!("/{}/method", track.id));
        let entries = app.store.entries(track, true, None).await?;
        paths.extend(subject_paths(track, &entries));
        paths.extend(entries.iter().map(|entry| entry_path(track, &entry.id)));
    }
    let mut out = format!("{XML}<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n");
    let origin = xml(origin(&app));
    for path in paths {
        writeln!(out, "<url><loc>{origin}{}</loc></url>", xml(&path)).unwrap();
    }
    out.push_str("</urlset>\n");
    Ok(document("application/xml; charset=utf-8", out))
}

pub async fn robots(State(app): State<App>) -> Response {
    document(
        TEXT,
        format!(
            "User-agent: *\nAllow: /\nDisallow: /admin\nDisallow: /auth\nDisallow: /api\nDisallow: /pilots\nDisallow: /phemus/pilot\nSitemap: {}/sitemap.xml\n",
            origin(&app)
        ),
    )
}

fn markdown_text(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        if c.is_control() {
            out.push(' ');
        } else {
            if matches!(
                c,
                '\\' | '[' | ']' | '<' | '>' | '*' | '_' | '`' | '#' | '!'
            ) {
                out.push('\\');
            }
            out.push(c);
        }
    }
    out
}

pub async fn llms(State(app): State<App>) -> Result<Response> {
    let site = &app.config().site;
    let origin = origin(&app);
    let mut out = format!(
        "# {}\n\n> {}\n\nPublished by {}.\n\n- [Methodology]({origin}/method)\n- [Site Atom feed]({origin}/feed.xml)\n- [Sitemap]({origin}/sitemap.xml)\n",
        markdown_text(&site.title),
        markdown_text(&site.tagline),
        markdown_text(&site.org_name)
    );
    for track in enabled(&app) {
        let slug = &track.id;
        writeln!(out, "\n## {}\n\n{}\n\n- [Ledger]({origin}/{slug})\n- [Atom]({origin}/{slug}/feed.xml) · [RSS]({origin}/{slug}/rss.xml)",
            markdown_text(&track.title), markdown_text(&track.description)).unwrap();
        if track.kind == TrackKind::LiveFeed {
            if !app.is_static() {
                for (label, endpoint) in [
                    ("Values JSON", format!("values?track={slug}")),
                    ("Developments JSON", format!("developments?track={slug}")),
                    ("Event stream", format!("stream?tracks={slug}")),
                ] {
                    writeln!(out, "- [{label}]({origin}/api/public/v1/{endpoint})").unwrap();
                }
            }
            let developments = app
                .live()?
                .developments(std::slice::from_ref(slug), None, 50)
                .await?;
            if !developments.is_empty() {
                writeln!(out, "\n### Recent developments\n").unwrap();
            }
            for item in developments {
                let url = nexus_core::endpoint(&item.data.canonical_url, true)
                    .map_err(Error::internal)?
                    .as_str()
                    .replace('\\', "%5C");
                writeln!(
                    out,
                    "- [{}](<{url}>) · {}",
                    markdown_text(&item.data.title),
                    markdown_text(&item.data.summary),
                )
                .unwrap();
            }
            continue;
        }
        if matches!(track.kind, TrackKind::Dandi | TrackKind::SubjectReview) {
            for file in ["results.tsv", "results.spreadsheet.tsv", "impact.json"] {
                writeln!(out, "- [{file}]({origin}/{slug}/data/{file})").unwrap();
            }
            for name in schema_names(track) {
                writeln!(out, "- [{name}]({origin}/{slug}/schema/{name})").unwrap();
            }
        }
        for entry in app.store.entries(track, true, None).await? {
            let path = entry_path(track, &entry.id);
            writeln!(out, "- [{}]({origin}{path}) · [CFF]({origin}{path}/citation.cff) · [BibTeX]({origin}{path}/citation.bib)",
                markdown_text(&entry_title(track, &entry))).unwrap();
        }
    }
    Ok(document(TEXT, out))
}

pub async fn site_atom(State(app): State<App>) -> Result<Response> {
    feed(&app, None, false).await
}

pub async fn track_atom(State(app): State<App>, Path(slug): Path<String>) -> Result<Response> {
    feed(&app, Some(app.track(&slug)?), false).await
}

pub async fn track_rss(State(app): State<App>, Path(slug): Path<String>) -> Result<Response> {
    feed(&app, Some(app.track(&slug)?), true).await
}

fn publication(entry: &Entry) -> Option<DateTime<Utc>> {
    entry
        .published_at
        .and_then(|epoch| DateTime::from_timestamp(epoch, 0))
}

struct FeedEntry {
    date: DateTime<Utc>,
    track: String,
    id: String,
    url: String,
    title: String,
    attribution: Option<(String, String)>,
}

async fn feed(app: &App, track: Option<&TrackConfig>, rss: bool) -> Result<Response> {
    let site = &app.config().site;
    let title = xml(track.map_or(&site.title, |t| &t.title));
    let description = xml(track.map_or(&site.tagline, |t| &t.description));
    let origin = xml(origin(app));
    let dir = track.map_or_else(String::new, |t| format!("/{}", t.id));
    let home = format!("{origin}{dir}{}", if dir.is_empty() { "/" } else { "" });
    let mut entries = Vec::new();
    let mut live_tracks = Vec::new();
    for t in enabled(app).filter(|t| track.is_none_or(|chosen| chosen.id == t.id)) {
        if t.kind == TrackKind::LiveFeed {
            live_tracks.push(t.id.clone());
            continue;
        }
        entries.extend(
            app.store
                .entries(t, true, None)
                .await?
                .into_iter()
                .filter_map(|entry| {
                    let date = publication(&entry)?;
                    let url = format!("{origin}{}", entry_path(t, &entry.id));
                    Some(FeedEntry {
                        date,
                        track: t.id.clone(),
                        id: url.clone(),
                        url,
                        title: xml(&entry_title(t, &entry)),
                        attribution: None,
                    })
                }),
        );
    }
    if !live_tracks.is_empty() {
        for entry in app.live()?.developments(&live_tracks, None, 100).await? {
            entries.push(FeedEntry {
                date: entry.data.occurred_at,
                track: entry.track,
                id: format!(
                    "{origin}/api/public/v1/developments?since_seq={}&amp;limit=1",
                    entry.seq - 1
                ),
                url: xml(&entry.data.canonical_url),
                title: xml(&entry.data.title),
                attribution: Some((xml(&entry.source_origin), xml(&entry.data.summary))),
            });
        }
    }
    entries.sort_unstable_by(|a, b| {
        b.date
            .cmp(&a.date)
            .then_with(|| a.track.cmp(&b.track))
            .then_with(|| a.id.cmp(&b.id))
    });
    let updated = entries
        .first()
        .map_or(DateTime::UNIX_EPOCH, |item| item.date);
    let atom_date = |date: DateTime<Utc>| date.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let mut out = if rss {
        format!(
            "{XML}<rss version=\"2.0\"><channel>\n<title>{title}</title><link>{home}</link><description>{description}</description>\n"
        )
    } else {
        let self_url = format!("{origin}{dir}/feed.xml");
        format!(
            "{XML}<feed xmlns=\"http://www.w3.org/2005/Atom\">\n<title>{title}</title><id>{self_url}</id><updated>{}</updated><subtitle>{description}</subtitle><author><name>{}</name></author><link rel=\"self\" href=\"{self_url}\"/><link href=\"{home}\"/>\n",
            atom_date(updated),
            xml(&site.org_name)
        )
    };
    for FeedEntry {
        date,
        id,
        url,
        title,
        attribution,
        ..
    } in entries
    {
        if rss {
            let guid_attr = if attribution.is_some() {
                " isPermaLink=\"false\""
            } else {
                ""
            };
            write!(
                out,
                "<item><title>{title}</title><link>{url}</link><guid{guid_attr}>{id}</guid>"
            )
            .unwrap();
            if crate::live::rss_date_supported(date) {
                write!(out, "<pubDate>{}</pubDate>", date.to_rfc2822()).unwrap();
            }
            if let Some((source, summary)) = attribution {
                write!(
                    out,
                    "<source url=\"{source}\">{source}</source><description>{summary}</description>"
                )
                .unwrap();
            }
            out.push_str("</item>\n");
        } else {
            write!(out, "<entry><title>{title}</title><id>{id}</id><link href=\"{url}\"/><updated>{}</updated><published>{}</published>",
                atom_date(date), atom_date(date)).unwrap();
            if let Some((source, summary)) = attribution {
                write!(out, "<author><name>{source}</name><uri>{source}</uri></author><summary>{summary}</summary>").unwrap();
            }
            out.push_str("</entry>\n");
        }
    }
    out.push_str(if rss {
        "</channel></rss>\n"
    } else {
        "</feed>\n"
    });
    Ok(document(
        if rss {
            "application/rss+xml; charset=utf-8"
        } else {
            "application/atom+xml; charset=utf-8"
        },
        out,
    ))
}

pub async fn review_citation(
    State(app): State<App>,
    Path((slug, id, name)): Path<(String, String, String)>,
) -> Result<Response> {
    citation(&app, app.review_track(&slug)?, &id, &name).await
}

pub async fn bundle_citation(
    State(app): State<App>,
    Path((slug, id, name)): Path<(String, String, String)>,
) -> Result<Response> {
    citation(&app, app.kind_track(&slug, TrackKind::Audit)?, &id, &name).await
}

async fn citation(app: &App, track: &TrackConfig, id: &str, name: &str) -> Result<Response> {
    if !valid_sha(id) || !matches!(name, "citation.cff" | "citation.bib") {
        return Err(Error::NotFound);
    }
    let entry = app
        .store
        .entry(track, id, true)
        .await?
        .ok_or(Error::NotFound)?;
    Ok(document(
        TEXT,
        citation_text(app, track, &entry, name == "citation.bib"),
    ))
}

pub(super) fn citation_text(app: &App, track: &TrackConfig, entry: &Entry, bib: bool) -> String {
    let url = format!("{}{}", origin(app), entry_path(track, &entry.id));
    let title = entry_title(track, entry);
    let org = &app.config().site.org_name;
    let date = publication(entry);
    if !bib {
        // JSON double-quoted strings are also YAML 1.2 scalars.
        let quote = |s: &str| serde_json::to_string(s).expect("serialize string");
        let mut out = format!(
            "cff-version: 1.2.0\nmessage: \"If you use this record, please cite it as below.\"\ntitle: {}\nauthors:\n  - name: {}\nurl: {}\n",
            quote(&title),
            quote(org),
            quote(&url)
        );
        if let Some(date) = date {
            writeln!(out, "date-released: {}", date.format("%Y-%m-%d")).unwrap();
        }
        return out;
    }
    let field = |s: &str| {
        let mut out = String::new();
        for c in s.chars() {
            match c {
                '\\' => out.push_str("\\textbackslash{}"),
                '~' => out.push_str("\\textasciitilde{}"),
                '^' => out.push_str("\\textasciicircum{}"),
                c if c.is_control() => out.push(' '),
                c if "{}$&#%_".contains(c) => {
                    out.push('\\');
                    out.push(c);
                }
                c => out.push(c),
            }
        }
        out
    };
    let mut out = format!(
        "@misc{{{}-{},\n  title = {{{}}},\n  author = {{{{{}}}}},\n  url = {{{url}}},\n",
        track.id,
        entry.id,
        field(&title),
        field(org)
    );
    if let Some(date) = date {
        writeln!(out, "  year = {{{}}},", date.format("%Y")).unwrap();
    }
    out.push_str("}\n");
    out
}
