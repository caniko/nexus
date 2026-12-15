use super::{App, Error, Page, Result, feeds, render, svg};
use crate::db::{Entry, RESULT_COLUMNS};
use crate::live::{Development, LiveValue};
use askama::Template;
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, header},
    response::{Html, IntoResponse, Response},
};
#[cfg(feature = "brick-disclosure")]
use nexus_core::bundle::FEEDBACK_SCHEMA;
#[cfg(feature = "brick-subject-review")]
use nexus_core::bundle::REVIEW_SCHEMA;
use nexus_core::bundle::valid_sha;
#[cfg(feature = "brick-dandi")]
use nexus_core::bundle::{DANDISET_SCHEMA, valid_dandiset};
use nexus_core::{TrackConfig, TrackKind};
use pulldown_cmark::{Event, Options, Parser, Tag, TagEnd, html};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::{BTreeSet, HashMap, HashSet};

#[derive(Template)]
#[template(path = "home.html")]
struct Home<'a> {
    page: Page<'a>,
    counts: [(&'static str, u64); 3],
    plot: String,
}

impl Home<'_> {
    fn has_records(&self) -> bool {
        self.counts.iter().any(|&(_, count)| count > 0)
    }
}

#[derive(Template)]
#[template(path = "live-feed.html")]
struct LiveFeed<'a> {
    page: Page<'a>,
    track: &'a TrackConfig,
    values: Vec<LiveValue>,
    developments: Vec<Development>,
}

#[derive(Template)]
#[template(path = "method.html")]
struct Method<'a> {
    page: Page<'a>,
    methods: Vec<(&'a TrackConfig, Vec<&'static str>)>,
    has_packages: bool,
}

#[derive(Template)]
#[template(path = "tracker.html")]
struct Tracker<'a> {
    page: Page<'a>,
    track: &'a TrackConfig,
    subject_route: &'static str,
    rows: Vec<TrackerRow<'a>>,
    label: &'static str,
    score: Vec<(String, String)>,
    previous: Option<String>,
    next: Option<String>,
    query: TrackerQuery,
    statuses: Vec<String>,
    counts: [(&'static str, u64); 3],
    plot: String,
}

struct TrackerRow<'a> {
    id: String,
    review: String,
    name: String,
    version: String,
    path: String,
    open: String,
    units: String,
    good: String,
    evidence: String,
    summary: Option<&'a ReviewSummary>,
}

#[derive(Template)]
#[template(path = "dandiset.html")]
struct Dataset<'a> {
    page: Page<'a>,
    track: &'a TrackConfig,
    label: &'static str,
    id: String,
    title: String,
    metadata: Vec<(String, String)>,
    raw: String,
    entries: Vec<(&'a Entry, ReviewSummary)>,
    timeline: Vec<(String, String)>,
    citation: Citation,
    findings: Vec<Finding>,
    metadata_sha: String,
    selected_path: String,
    selected_label: String,
}

#[derive(Template)]
#[template(path = "detail.html")]
struct Detail<'a> {
    page: Page<'a>,
    track: &'a TrackConfig,
    subject_route: &'static str,
    label: &'static str,
    title: String,
    id: String,
    dandiset_id: Option<String>,
    status: &'static str,
    moderation_state: String,
    summary: Option<ReviewSummary>,
    report: String,
    artifacts: Vec<(String, String)>,
    findings: Vec<Finding>,
    assets: Vec<AssetRow>,
    provenance: Vec<(String, String)>,
    contributor: Vec<(&'static str, String)>,
    improvements: Vec<Improvement>,
    supersedes: Option<(String, bool)>,
    superseded_by: Option<String>,
    raw: String,
    citation: Citation,
    metrics: Vec<Metric>,
}

struct Citation {
    path: String,
    bib: String,
    doi: Option<String>,
}

struct AssetRow {
    path: String,
    status: String,
    evidence: String,
    before: String,
    after: String,
    measured: String,
    screened: String,
    changes: String,
}

struct Finding {
    code: String,
    id: String,
    metric: String,
    units: String,
    details: Vec<(&'static str, String)>,
    verified: bool,
    statement: String,
    evidence: Vec<(String, String, String)>,
}

struct Improvement {
    id: String,
    kind: String,
    description: String,
    addresses: Vec<String>,
    deliverable: Option<(String, String)>,
    details: Vec<(&'static str, String)>,
}

pub(super) struct ReviewSummary {
    pub(super) label: String,
    pub(super) verification: String,
    pub(super) selection: String,
    pub(super) tiers: String,
    pub(super) archive: Option<String>,
    pub(super) draft: bool,
}

impl ReviewSummary {
    pub(super) fn new(track: &TrackConfig, entry: &Entry) -> Self {
        let doc = &entry.document;
        let version = crate::db::admin::review_version(doc);
        let findings = items(&doc["findings"]);
        let verified = findings
            .iter()
            .filter(|f| f["human_verified"] == true)
            .count();
        let verification = if findings.is_empty() {
            "No findings to verify".into()
        } else {
            format!("{verified} of {} findings human-verified", findings.len())
        };
        let selection = match (
            doc["asset_selection"]["policy"].as_str(),
            doc["asset_selection"]["scope"].as_str(),
        ) {
            (Some("all"), Some("nwb")) => "All NWB assets",
            (Some("sample"), Some("nwb")) => "Sample of NWB assets",
            (Some("all"), _) => "All assets in the archive",
            (Some("sample"), _) => "Sample of assets in the archive",
            _ => "Not recorded",
        };
        let tiers = items(&doc["assets"])
            .iter()
            .map(|asset| asset["evidence_level"].as_str().unwrap_or("Not recorded"))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
            .join(", ");
        // DANDI IDs and versions are validated when DANDI reviews are ingested.
        let archive = entry
            .dandiset_id
            .as_ref()
            .filter(|_| track.kind == TrackKind::Dandi)
            .map(|id| format!("https://dandiarchive.org/dandiset/{id}/{version}"));
        Self {
            label: crate::db::admin::review_label(doc, &version, entry.published_at.is_some()),
            verification,
            selection: selection.into(),
            tiers: if tiers.is_empty() {
                "Not recorded".into()
            } else {
                tiers
            },
            archive,
            draft: version == "draft",
        }
    }
}
struct Metric {
    name: String,
    headings: Vec<String>,
    rows: Vec<Vec<String>>,
}

#[derive(Template)]
#[template(path = "audit.html")]
struct Audit<'a> {
    page: Page<'a>,
    track: &'a TrackConfig,
    bundles: Vec<(String, String, String, usize)>,
    query: TrackerQuery,
    statuses: Vec<String>,
    previous: Option<String>,
    next: Option<String>,
    counts: [(&'static str, u64); 2],
    plot: String,
}

pub(crate) const FONTS: &[(&str, &[u8])] = {
    macro_rules! fonts {
        ($($name:literal),+ $(,)?) => { &[$(($name, include_bytes!(concat!("../../../../assets/fonts/", $name)))),+] };
    }
    fonts!(
        "source-serif-4-regular.woff2",
        "source-serif-4-italic.woff2",
        "source-serif-4-semibold.woff2",
        "ibm-plex-mono-regular.woff2",
        "ibm-plex-mono-medium.woff2",
    )
};

pub async fn font(Path(name): Path<String>) -> Result<Response> {
    let (_, data) = FONTS
        .iter()
        .find(|(file, _)| *file == name)
        .ok_or(Error::NotFound)?;
    Ok((
        [
            (header::CONTENT_TYPE, "font/woff2"),
            (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
        ],
        *data,
    )
        .into_response())
}

pub async fn style() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        [
            tartan_ui_assets::LAYOUT_STYLES,
            include_str!("../../templates/style.css"),
        ]
        .concat(),
    )
}

pub async fn favicon() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "image/svg+xml")],
        include_str!("../../templates/favicon.svg"),
    )
}

pub async fn home(State(app): State<App>, headers: HeaderMap) -> Result<Html<String>> {
    let browser = app.browser_session(&headers).await?;
    let page = app
        .page("", "/", "", &app.config().site.tagline)
        .with_session(browser.as_ref());
    let mut counts = [
        ("Subjects reviewed", 0),
        ("Assets reviewed", 0),
        ("Audit bundles", 0),
    ];
    for track in &page.navigation {
        if track.kind == TrackKind::Audit {
            counts[2].1 += app.store.entries(track, true, None).await?.len() as u64;
        } else if track.kind != TrackKind::LiveFeed {
            let impact = app.store.public_impact(track).await?;
            counts[0].1 += impact["dandisets_reviewed"].as_u64().unwrap_or(0);
            counts[1].1 += impact["assets_reviewed"].as_u64().unwrap_or(0);
        }
    }
    render(Home {
        page,
        plot: svg::bars("Published portfolio coverage by record type", &counts),
        counts,
    })
}

pub async fn method(State(app): State<App>, headers: HeaderMap) -> Result<Html<String>> {
    method_page(&app, None, &headers).await
}

pub async fn track_method(
    State(app): State<App>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    method_page(&app, Some(app.track(&slug)?), &headers).await
}

async fn method_page(
    app: &App,
    track: Option<&TrackConfig>,
    headers: &HeaderMap,
) -> Result<Html<String>> {
    let browser = app.browser_session(headers).await?;
    let (active, path, title, description) = match track {
        Some(track) => (
            track.id.as_str(),
            format!("/{}/method", track.id),
            format!("{} method", track.title),
            format!(
                "How to verify, interpret, and cite records in {}.",
                track.title
            ),
        ),
        None => (
            "method",
            "/method".into(),
            "Method".into(),
            "How to verify records, interpret evidence, and cite published results.".into(),
        ),
    };
    let page = app
        .page(active, &path, &title, &description)
        .with_session(browser.as_ref());
    let methods: Vec<_> = page
        .navigation
        .iter()
        .copied()
        .filter(|t| track.is_none_or(|track| track.id == t.id))
        .map(|t| (t, schema_names(t)))
        .collect();
    let has_packages = methods.iter().any(|(t, _)| t.kind != TrackKind::LiveFeed);
    render(Method {
        page,
        methods,
        has_packages,
    })
}

fn items(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or(&[])
}

fn display(value: &Value) -> String {
    match value {
        Value::Null => "N/A".to_owned(),
        Value::String(s) => s.clone(),
        _ => value.to_string(),
    }
}

fn dataset_title(metadata: Option<&Value>, review: &Entry, id: &str) -> String {
    metadata
        .and_then(|m| m["name"].as_str())
        .or_else(|| review.document["dandiset"]["name"].as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(id)
        .to_owned()
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct TrackerQuery {
    page: u32,
    q: String,
    status: String,
    sort: String,
}

const PAGE_SIZE: u32 = 100;

impl TrackerQuery {
    fn has_filters(&self) -> bool {
        !self.q.trim().is_empty() || !self.status.is_empty() || !self.sort.is_empty()
    }

    fn matches(&self, status: &str, fields: &[&str], term: &str) -> bool {
        (self.status.is_empty() || self.status.eq_ignore_ascii_case(status))
            && (term.is_empty()
                || fields
                    .iter()
                    .any(|field| field.to_lowercase().contains(term)))
    }

    fn page_url(&self, track: &TrackConfig, page: u32) -> String {
        let filters = [
            ("q", &self.q),
            ("status", &self.status),
            ("sort", &self.sort),
        ];
        let params = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(filters.into_iter().filter(|(_, value)| !value.is_empty()))
            .append_pair("page", &page.to_string())
            .finish();
        format!("/{}?{params}", track.id)
    }

    fn offset(&self) -> i64 {
        i64::from(self.page) * i64::from(PAGE_SIZE)
    }

    fn paginate<T>(
        &self,
        track: &TrackConfig,
        rows: &mut Vec<T>,
        apply_offset: bool,
    ) -> (Option<String>, Option<String>) {
        if apply_offset {
            let start = usize::try_from(self.offset())
                .unwrap_or(usize::MAX)
                .min(rows.len());
            rows.drain(..start);
        }
        let previous = self.page.checked_sub(1).map(|p| self.page_url(track, p));
        let next = if rows.len() > PAGE_SIZE as usize {
            self.page.checked_add(1).map(|p| self.page_url(track, p))
        } else {
            None
        };
        rows.truncate(PAGE_SIZE as usize);
        (previous, next)
    }
}

fn subject_route(track: &TrackConfig) -> &'static str {
    match track.kind {
        TrackKind::Dandi => "dandisets",
        _ => "subjects",
    }
}

pub(super) fn subject_label(track: &TrackConfig) -> &'static str {
    if track.kind == TrackKind::Dandi {
        "Dandiset"
    } else {
        "Subject"
    }
}

fn superseded_ids(entries: &[Entry]) -> HashSet<&str> {
    entries
        .iter()
        .filter_map(|entry| entry.document["supersedes"].as_str())
        .collect()
}

pub async fn track_index(
    State(app): State<App>,
    Path(slug): Path<String>,
    Query(query): Query<TrackerQuery>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    let track = app.track(&slug)?;
    let browser = app.browser_session(&headers).await?;
    let page = app
        .page(
            &track.id,
            &format!("/{}", track.id),
            &track.title,
            &track.description,
        )
        .with_session(browser.as_ref());
    if track.kind == TrackKind::Audit {
        return audit_index(&app, track, query, page).await;
    }
    if track.kind == TrackKind::LiveFeed {
        let tracks = std::slice::from_ref(&track.id);
        let live = app.live()?;
        let (values, developments) = tokio::try_join!(
            live.values_page(tracks, None, None, super::live::VALUES_PAGE_SIZE),
            live.developments(tracks, None, 50),
        )?;
        return render(LiveFeed {
            page,
            track,
            values,
            developments,
        });
    }
    // ponytail: scan the public projection for filtered/sorted requests until
    // ledger size warrants pushing predicates and ordering into the store.
    let scan = app.is_static() || query.has_filters();
    let (rows, impact, entries) = tokio::try_join!(
        async {
            if scan {
                app.store.public_results(track, None, 0).await
            } else {
                app.store
                    .public_tracker(track, PAGE_SIZE + 1, query.offset())
                    .await
            }
        },
        app.store.public_impact(track),
        app.store.entries(track, true, None),
    )?;
    let summaries: HashMap<_, _> = entries
        .iter()
        .map(|entry| (entry.id.as_str(), ReviewSummary::new(track, entry)))
        .collect();
    let mut rows: Vec<_> = rows
        .into_iter()
        .map(|row| {
            let get = |column| {
                let index = RESULT_COLUMNS
                    .iter()
                    .position(|&name| name == column)
                    .expect("tracker column");
                row[index].clone().unwrap_or_else(|| "N/A".into())
            };
            let review = get("review_id");
            TrackerRow {
                id: get("dandiset_id"),
                summary: summaries.get(review.as_str()),
                review,
                name: get("dandiset_name"),
                version: get("version"),
                path: get("path"),
                open: get("open_status"),
                units: get("units_before"),
                good: get("good_before"),
                evidence: get("evidence_level"),
            }
        })
        .collect();
    let superseded = superseded_ids(&entries);
    let current = || {
        entries
            .iter()
            .filter(|entry| !superseded.contains(entry.id.as_str()))
    };
    let statuses = current()
        .flat_map(|e| items(&e.document["assets"]))
        .filter_map(|asset| asset["open_status"].as_str())
        .map(str::to_owned)
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    if scan && !app.is_static() {
        let term = query.q.trim().to_lowercase();
        rows.retain(|r| {
            query.matches(
                &r.open,
                &[&r.id, &r.name, &r.version, &r.path, &r.review],
                &term,
            )
        });
        match query.sort.as_str() {
            "title" => rows.sort_by_cached_key(|r| r.name.to_lowercase()),
            "units" => rows.sort_by_cached_key(|r| std::cmp::Reverse(r.units.parse::<u64>().ok())),
            "status" => rows.sort_by(|a, b| a.open.cmp(&b.open)),
            _ => {}
        }
    }
    let (previous, next) = if app.is_static() {
        (None, None)
    } else {
        query.paginate(track, &mut rows, scan)
    };
    let score = impact
        .as_object()
        .ok_or_else(|| Error::internal("impact score is not an object"))?
        .iter()
        .map(|(k, v)| (k.replace('_', " "), display(v)))
        .collect();
    let findings: Vec<_> = current()
        .flat_map(|e| items(&e.document["findings"]))
        .collect();
    let counts = [
        (
            if track.kind == TrackKind::Dandi {
                "Dandisets reviewed"
            } else {
                "Subjects reviewed"
            },
            impact["dandisets_reviewed"].as_u64().unwrap_or(0),
        ),
        (
            "Assets reviewed",
            impact["assets_reviewed"].as_u64().unwrap_or(0),
        ),
        ("Findings recorded", findings.len() as u64),
    ];
    let mut figures = vec![
        ("Findings", counts[2].1),
        (
            "Human-verified findings",
            findings
                .iter()
                .filter(|f| f["human_verified"] == true)
                .count() as u64,
        ),
    ];
    if track.disclosure {
        figures.push((
            "Notifications sent",
            impact["n_feedback_sent"].as_u64().unwrap_or(0),
        ));
    }
    render(Tracker {
        page,
        track,
        subject_route: subject_route(track),
        label: subject_label(track),
        rows,
        score,
        previous,
        next,
        query,
        statuses,
        counts,
        plot: svg::bars(
            "Published findings, verification and disclosure activity",
            &figures,
        ),
    })
}

pub async fn dandiset(
    State(app): State<App>,
    Path((slug, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    let track = app.kind_track(&slug, TrackKind::Dandi)?;
    dataset(&app, track, id, headers).await
}

pub async fn subject(
    State(app): State<App>,
    Path((slug, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    let track = app.review_track(&slug)?;
    dataset(&app, track, id, headers).await
}

async fn dataset(
    app: &App,
    track: &TrackConfig,
    id: String,
    headers: HeaderMap,
) -> Result<Html<String>> {
    #[cfg(feature = "brick-dandi")]
    if track.kind == TrackKind::Dandi && !valid_dandiset(&id) {
        return Err(Error::NotFound);
    }
    let browser = app.browser_session(&headers).await?;
    let public = !browser.as_ref().is_some_and(crate::auth::Browser::reviewer);
    let entries = app.store.entries(track, public, Some(&id)).await?;
    let superseded = superseded_ids(&entries);
    let first = entries
        .iter()
        .max_by_key(|entry| {
            (
                !superseded.contains(entry.id.as_str()),
                entry.published_at,
                &entry.id,
            )
        })
        .ok_or(Error::NotFound)?;
    let metadata = app.store.metadata(track, &id, public).await?;
    let title = dataset_title(metadata.as_ref(), first, &id);
    let highlights = metadata
        .as_ref()
        .map(metadata_highlights)
        .unwrap_or_default();
    let log = app.store.feedback(track, Some(&id), public).await?;
    let mut timeline: Vec<_> = log
        .iter()
        .flat_map(|f| items(&f["events"]))
        .map(|e| (display(&e["at"]), display(&e["status"])))
        .collect();
    timeline.sort();
    let citation = entry_citation(app, track, first, metadata.as_ref());
    let findings = review_findings(&first.document);
    let raw = metadata
        .as_ref()
        .map(canonical)
        .transpose()?
        .unwrap_or_default();
    let metadata_sha = if raw.is_empty() {
        String::new()
    } else {
        nexus_core::sha256(raw.as_bytes())
    };
    render(Dataset {
        page: app
            .page(
                &track.id,
                &format!("/{}/{}/{id}", track.id, subject_route(track)),
                &format!("{} {id}", subject_label(track)),
                &format!(
                    "Review records, evidence, and metadata for {} {id}.",
                    subject_label(track)
                ),
            )
            .with_session(browser.as_ref())
            .private(!public),
        track,
        label: subject_label(track),
        id,
        title,
        metadata: metadata_pairs(&highlights),
        raw,
        entries: entries
            .iter()
            .map(|entry| (entry, ReviewSummary::new(track, entry)))
            .collect(),
        timeline,
        citation,
        findings,
        metadata_sha,
        selected_path: feeds::entry_path(track, &first.id),
        selected_label: ReviewSummary::new(track, first).label,
    })
}

pub(super) fn metadata_highlights(metadata: &Value) -> Value {
    let mut fields = Map::new();
    for name in [
        "description",
        "license",
        "doi",
        "species",
        "modality",
        "anatomy",
        "probe",
        "sorter",
        "unique_metadata",
    ] {
        if let Some(value) = metadata.get(name) {
            fields.insert(name.to_owned(), value.clone());
        }
    }
    Value::Object(fields)
}

pub async fn review(
    State(app): State<App>,
    Path((slug, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    detail(&app, id, headers, app.review_track(&slug)?).await
}

pub async fn bundle(
    State(app): State<App>,
    Path((slug, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    detail(&app, id, headers, app.kind_track(&slug, TrackKind::Audit)?).await
}

fn canonical(value: &Value) -> Result<String> {
    let bytes = nexus_core::canonical_json_bytes(value).map_err(Error::internal)?;
    String::from_utf8(bytes).map_err(Error::internal)
}

fn metadata_pairs(value: &Value) -> Vec<(String, String)> {
    value
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, value)| !value.is_null())
        .map(|(key, value)| (key.replace('_', " "), display(value)))
        .collect()
}

fn doi_link(value: &Value) -> Option<String> {
    let doi = value.as_str()?.trim();
    if let Ok(url) = url::Url::parse(doi) {
        return (url.scheme() == "https"
            && url.host_str() == Some("doi.org")
            && url.username().is_empty()
            && url.password().is_none())
        .then(|| url.to_string());
    }
    if doi.starts_with("10.")
        && let Some((prefix, suffix)) = doi.split_once('/')
        && !suffix.is_empty()
        && prefix[3..].bytes().all(|c| c.is_ascii_digit())
        && prefix.len() > 3
        && !doi.chars().any(char::is_whitespace)
    {
        let mut url = url::Url::parse("https://doi.org").expect("DOI resolver URL");
        url.set_path(doi);
        return Some(url.into());
    }
    None
}

fn entry_citation(
    app: &App,
    track: &TrackConfig,
    entry: &Entry,
    metadata: Option<&Value>,
) -> Citation {
    let doi = metadata
        .and_then(|m| doi_link(&m["doi"]))
        .or_else(|| doi_link(&entry.document["dandiset"]["doi"]))
        .or_else(|| doi_link(&entry.document["unique_metadata"]["doi"]));
    let path = feeds::entry_path(track, &entry.id);
    if entry.published_at.is_none() {
        return Citation {
            path: String::new(),
            bib: String::new(),
            doi,
        };
    }
    Citation {
        path,
        bib: feeds::citation_text(app, track, entry, true),
        doi,
    }
}

fn review_findings(doc: &Value) -> Vec<Finding> {
    let mut paths = HashMap::<_, Vec<_>>::new();
    for file in items(&doc["files"]) {
        if let (Some(hash), Some(path)) = (file["sha256"].as_str(), file["path"].as_str()) {
            paths.entry(hash).or_default().push(path);
        }
    }
    items(&doc["findings"])
        .iter()
        .map(|f| Finding {
            code: display(&f["code"]),
            id: display(&f["id"]),
            metric: display(&f["metric"]),
            units: display(&f["n_units"]),
            details: detail_fields(
                f,
                [
                    ("Severity", "severity"),
                    ("Scope", "scope"),
                    ("Asset ID", "asset_id"),
                    ("Unit IDs", "unit_ids"),
                    ("Unit ID namespace", "unit_id_namespace"),
                    ("Value", "value"),
                    ("Threshold", "threshold"),
                ],
            ),
            verified: f["human_verified"] == true,
            statement: f["statement_md"].as_str().map(markdown).unwrap_or_default(),
            evidence: items(&f["evidence"])
                .iter()
                .map(|e| {
                    let hash = display(&e["artifact_sha256"]);
                    let path = paths
                        .get(hash.as_str())
                        .map_or_else(|| "Evidence artifact".into(), |paths| paths.join(", "));
                    (hash, path, display(&e["pointer"]))
                })
                .collect(),
        })
        .collect()
}

fn detail_fields(
    doc: &Value,
    fields: impl IntoIterator<Item = (&'static str, &'static str)>,
) -> Vec<(&'static str, String)> {
    fields
        .into_iter()
        .filter_map(|(label, name)| {
            let value = &doc[name];
            (!value.is_null()).then(|| (label, display(value)))
        })
        .collect()
}

async fn detail(
    app: &App,
    id: String,
    headers: HeaderMap,
    track: &TrackConfig,
) -> Result<Html<String>> {
    if !valid_sha(&id) {
        return Err(Error::NotFound);
    }
    let browser = app.browser_session(&headers).await?;
    let public_only = !browser.as_ref().is_some_and(crate::auth::Browser::reviewer);
    let entry = app
        .store
        .entry(track, &id, public_only)
        .await?
        .ok_or(Error::NotFound)?;
    let doc = &entry.document;
    let files = items(&doc["files"]);
    let report_hash = files
        .iter()
        .find(|f| f["path"] == "report.md")
        .and_then(|f| f["sha256"].as_str())
        .ok_or_else(|| Error::internal("stored package has no report artifact"))?;
    let blob = app
        .store
        .artifact(track, report_hash, public_only)
        .await?
        .ok_or(Error::NotFound)?;
    let report = markdown(std::str::from_utf8(&blob.data).map_err(Error::internal)?);
    let artifacts: Vec<_> = files
        .iter()
        .map(|f| (display(&f["path"]), display(&f["sha256"])))
        .collect();
    let title = match track.kind {
        TrackKind::Dandi => format!("Dandiset {} review", display(&doc["dandiset"]["id"])),
        TrackKind::SubjectReview => format!("Subject {} review", display(&doc["dandiset"]["id"])),
        TrackKind::Audit => display(&doc["title"]),
        TrackKind::LiveFeed => return Err(Error::NotFound),
    };
    let findings = review_findings(doc);
    let mut provenance = Vec::new();
    for (label, value) in [
        ("Schema version", &doc["schema_version"]),
        ("Created at", &doc["created_at"]),
        ("Reviewed version", &doc["dandiset"]["version"]),
        ("Asset selection policy", &doc["asset_selection"]["policy"]),
    ] {
        if !value.is_null() {
            provenance.push((label.into(), display(value)));
        }
    }
    for model in items(&doc["models"]) {
        provenance.extend(metadata_pairs(model));
    }
    if let Some(published) = entry
        .published_at
        .and_then(|epoch| chrono::DateTime::from_timestamp(epoch, 0))
    {
        provenance.push((
            "Published at".into(),
            published.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        ));
    }
    let assets = items(&doc["assets"])
        .iter()
        .map(|a| AssetRow {
            path: display(&a["path"]),
            status: display(&a["open_status"]),
            evidence: display(&a["evidence_level"]),
            before: display(&a["units_before"]),
            after: display(&a["units_after"]),
            measured: display(&a["n_good_rp_contaminated"]),
            screened: display(&a["n_good_rp_screened"]),
            changes: format!(
                "{} / {} / {} / {}",
                display(&a["n_merges"]),
                display(&a["n_splits"]),
                display(&a["n_removed"]),
                display(&a["n_relabelled"])
            ),
        })
        .collect();
    let metadata = if let Some(subject) = &entry.dandiset_id {
        app.store.metadata(track, subject, public_only).await?
    } else {
        None
    };
    let citation = entry_citation(app, track, &entry, metadata.as_ref());
    let supersedes = if let Some(previous) = doc["supersedes"].as_str().filter(|id| valid_sha(id)) {
        let visible = app
            .store
            .entry(track, previous, public_only)
            .await?
            .is_some();
        Some((previous.to_owned(), visible))
    } else {
        None
    };
    let superseded_by = if let Some(subject) = &entry.dandiset_id {
        app.store
            .entries(track, true, Some(subject))
            .await?
            .into_iter()
            .filter(|candidate| candidate.document["supersedes"].as_str() == Some(id.as_str()))
            .max_by(|a, b| a.published_at.cmp(&b.published_at).then(a.id.cmp(&b.id)))
            .map(|candidate| candidate.id)
    } else {
        None
    };
    let improvements = items(&doc["improvements"])
        .iter()
        .map(|improvement| Improvement {
            id: display(&improvement["id"]),
            kind: display(&improvement["kind"]),
            description: improvement["description_md"]
                .as_str()
                .map(markdown)
                .unwrap_or_default(),
            addresses: items(&improvement["addresses"])
                .iter()
                .map(display)
                .collect(),
            deliverable: improvement["deliverable_sha256"]
                .as_str()
                .and_then(|sha| artifacts.iter().find(|(_, hash)| hash == sha).cloned()),
            details: detail_fields(
                improvement,
                [
                    ("Asset", "asset_id"),
                    ("Units affected", "n_units"),
                    ("Metric", "metric"),
                    ("Before", "before"),
                    ("After", "after"),
                ],
            ),
        })
        .collect();
    #[cfg(feature = "brick-audit")]
    let metrics = audit_metrics(app, track, files, public_only).await?;
    #[cfg(not(feature = "brick-audit"))]
    let metrics = Vec::new();
    render(Detail {
        page: app
            .page(
                &track.id,
                &feeds::entry_path(track, &id),
                &title,
                &format!("Report, provenance, and supporting evidence for {title}."),
            )
            .with_session(browser.as_ref())
            .private(entry.published_at.is_none()),
        track,
        subject_route: subject_route(track),
        label: subject_label(track),
        title,
        id,
        summary: (track.kind != TrackKind::Audit).then(|| ReviewSummary::new(track, &entry)),
        dandiset_id: entry.dandiset_id,
        status: if entry.published_at.is_some() {
            "Published"
        } else {
            "Private preview"
        },
        moderation_state: if entry.published_at.is_some() {
            "published".into()
        } else {
            entry.state
        },
        report,
        artifacts,
        findings,
        assets,
        provenance,
        contributor: detail_fields(
            &doc["contributor"],
            [
                ("Name", "name"),
                ("Affiliation", "affiliation"),
                ("ORCID", "orcid"),
                ("Handle", "handle"),
            ],
        ),
        improvements,
        supersedes,
        superseded_by,
        raw: canonical(doc)?,
        citation,
        metrics,
    })
}

fn markdown(input: &str) -> String {
    let mut output = String::new();
    // Drop both halves of unsafe links. End tags have no destination.
    let mut active = Vec::new();
    let events = Parser::new_ext(
        input,
        Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH,
    )
    .filter_map(|e| match e {
        Event::Html(raw) | Event::InlineHtml(raw) => Some(Event::Text(raw)),
        Event::Start(Tag::Link { ref dest_url, .. }) => {
            let safe = url::Url::parse(dest_url)
                .is_ok_and(|u| u.scheme() == "https" && u.host().is_some());
            active.push(safe);
            safe.then_some(e)
        }
        Event::End(TagEnd::Link) => active.pop().unwrap_or(false).then_some(e),
        Event::Start(Tag::Image { .. }) | Event::End(TagEnd::Image) => None,
        _ => Some(e),
    });
    html::push_html(&mut output, events);
    output
}

async fn audit_index(
    app: &App,
    track: &TrackConfig,
    query: TrackerQuery,
    page: Page<'_>,
) -> Result<Html<String>> {
    let mut entries = app.store.entries(track, true, None).await?;
    let counts = [
        ("Published bundles", entries.len() as u64),
        (
            "Metric tables",
            entries
                .iter()
                .map(|e| {
                    items(&e.document["files"])
                        .iter()
                        .filter(|f| {
                            f["path"].as_str().is_some_and(|path| {
                                track.metric_tables.iter().any(|name| name == path)
                            })
                        })
                        .count() as u64
                })
                .sum(),
        ),
    ];
    let term = query.q.trim().to_lowercase();
    entries.retain(|e| {
        query.matches(
            "published",
            &[
                &e.id,
                e.document["title"].as_str().unwrap_or(""),
                e.document["created_at"].as_str().unwrap_or(""),
            ],
            &term,
        )
    });
    match query.sort.as_str() {
        "title" => entries
            .sort_by_cached_key(|e| e.document["title"].as_str().unwrap_or("").to_lowercase()),
        "oldest" => entries.sort_by(|a, b| {
            a.published_at
                .cmp(&b.published_at)
                .then_with(|| a.id.cmp(&b.id))
        }),
        _ => entries.sort_by(|a, b| {
            b.published_at
                .cmp(&a.published_at)
                .then_with(|| a.id.cmp(&b.id))
        }),
    }
    let (previous, next) = if app.is_static() {
        (None, None)
    } else {
        query.paginate(track, &mut entries, true)
    };
    render(Audit {
        page,
        track,
        query,
        statuses: vec!["published".into()],
        previous,
        next,
        plot: svg::bars(
            "Published audit bundles and configured metric tables",
            &counts,
        ),
        counts,
        bundles: entries
            .into_iter()
            .map(|e| {
                (
                    e.id,
                    display(&e.document["title"]),
                    display(&e.document["created_at"]),
                    items(&e.document["files"]).len(),
                )
            })
            .collect(),
    })
}

#[cfg(feature = "brick-audit")]
async fn audit_metrics(
    app: &App,
    track: &TrackConfig,
    files: &[Value],
    public_only: bool,
) -> Result<Vec<Metric>> {
    use nexus_core::bundle::MetricTable;
    let mut metrics = Vec::new();
    for name in &track.metric_tables {
        let Some(sha) = files
            .iter()
            .find(|f| f["path"].as_str() == Some(name))
            .and_then(|f| f["sha256"].as_str())
        else {
            continue;
        };
        let blob = app
            .store
            .artifact(track, sha, public_only)
            .await?
            .ok_or(Error::NotFound)?;
        let (headings, rows) = match MetricTable::parse(name, &blob.data)
            .map_err(Error::internal)?
        {
            MetricTable::Csv { headers, rows } => (headers, rows),
            MetricTable::Json(Value::Object(fields)) => (
                vec!["Metric".into(), "Value".into()],
                fields
                    .into_iter()
                    .map(|(key, value)| vec![key, display(&value)])
                    .collect(),
            ),
            MetricTable::Json(Value::Array(values))
                if !values.is_empty() && values.iter().all(Value::is_object) =>
            {
                let headings: Vec<_> = values
                    .iter()
                    .flat_map(|v| {
                        v.as_object()
                            .into_iter()
                            .flatten()
                            .map(|(key, _)| key.clone())
                    })
                    .collect::<std::collections::BTreeSet<_>>()
                    .into_iter()
                    .collect();
                // Avoid expanding a sparse array into an unbounded dense table.
                if headings.is_empty() || headings.len().saturating_mul(values.len()) > 250_000 {
                    json_rows(values)
                } else {
                    let rows = values
                        .iter()
                        .map(|v| headings.iter().map(|key| display(&v[key])).collect())
                        .collect();
                    (headings, rows)
                }
            }
            MetricTable::Json(Value::Array(values)) => json_rows(values),
            MetricTable::Json(value) => (vec!["Value".into()], vec![vec![display(&value)]]),
        };
        metrics.push(Metric {
            name: name.clone(),
            headings,
            rows,
        });
    }
    Ok(metrics)
}

#[cfg(feature = "brick-audit")]
fn json_rows(values: Vec<Value>) -> (Vec<String>, Vec<Vec<String>>) {
    (
        vec!["Row".into(), "Value".into()],
        values
            .iter()
            .enumerate()
            .map(|(i, value)| vec![(i + 1).to_string(), display(value)])
            .collect(),
    )
}

pub(crate) fn schema_names(track: &TrackConfig) -> Vec<&'static str> {
    ["review-1.json", "dandiset-1.json", "feedback-1.json"]
        .into_iter()
        .filter(|name| schema_content(track, name).is_some())
        .collect()
}

fn schema_content(_track: &TrackConfig, name: &str) -> Option<&'static str> {
    if _track.kind == TrackKind::LiveFeed {
        return None;
    }
    if _track.kind == TrackKind::Audit {
        return None;
    }
    match name {
        #[cfg(feature = "brick-subject-review")]
        "review-1.json" => Some(REVIEW_SCHEMA),
        #[cfg(feature = "brick-dandi")]
        "dandiset-1.json" if _track.kind == TrackKind::Dandi => Some(DANDISET_SCHEMA),
        #[cfg(feature = "brick-disclosure")]
        "feedback-1.json" if _track.disclosure => Some(FEEDBACK_SCHEMA),
        _ => None,
    }
}

pub async fn schema(
    State(app): State<App>,
    Path((slug, name)): Path<(String, String)>,
) -> Result<Response> {
    let content = schema_content(app.review_track(&slug)?, &name).ok_or(Error::NotFound)?;
    Ok(([(header::CONTENT_TYPE, "application/schema+json")], content).into_response())
}

pub async fn get_artifact(
    State(app): State<App>,
    Path((slug, sha)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response> {
    let track = app.track(&slug)?;
    if !valid_sha(&sha) {
        return Err(Error::NotFound);
    }
    let public_only = !app
        .browser_session(&headers)
        .await?
        .is_some_and(|b| b.reviewer());
    let blob = app
        .store
        .artifact(track, &sha, public_only)
        .await?
        .ok_or(Error::NotFound)?;
    let suffix = blob
        .path
        .rsplit_once('.')
        .map(|(_, ext)| ext.to_ascii_lowercase())
        .unwrap_or_default();
    let filename = if blob.kind == "report_html" || matches!(suffix.as_str(), "htm" | "html") {
        format!("{}_report.html", track.id)
    } else {
        let base = blob.path.rsplit('/').next().unwrap_or("");
        if !base.is_empty()
            && base.len() <= 100
            && base
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
        {
            base.to_owned()
        } else {
            "artifact.bin".into()
        }
    };
    let mime = match suffix.as_str() {
        "csv" => "text/csv; charset=utf-8",
        "json" => "application/json",
        "md" => "text/markdown; charset=utf-8",
        _ => "application/octet-stream",
    };
    let disposition = format!("attachment; filename=\"{filename}\"");
    Ok((
        [
            (header::CONTENT_TYPE, mime),
            (header::CONTENT_DISPOSITION, &disposition),
            (
                header::CONTENT_SECURITY_POLICY,
                "sandbox; default-src 'none'",
            ),
        ],
        blob.data,
    )
        .into_response())
}

pub async fn impact_json(State(app): State<App>, Path(slug): Path<String>) -> Result<Json<Value>> {
    Ok(Json(
        app.store.public_impact(app.review_track(&slug)?).await?,
    ))
}

fn tsv<'a>(
    output: &mut String,
    fields: impl IntoIterator<Item = Option<&'a str>>,
    spreadsheet: bool,
) {
    for (i, field) in fields.into_iter().enumerate() {
        if i > 0 {
            output.push('\t');
        }
        let Some(field) = field else { continue };
        let neutralize = spreadsheet
            && (field.trim_start().starts_with(['=', '+', '-', '@'])
                || field.starts_with(['\t', '\r', '\n']));
        // Unquoted empty is SQL NULL; quoted empty is a real empty string.
        let quoted = field.is_empty() || field.contains(['\t', '\n', '\r', '"']);
        if quoted {
            output.push('"');
        }
        if neutralize {
            output.push('\'');
        }
        if quoted {
            output.push_str(&field.replace('"', "\"\""));
            output.push('"');
        } else {
            output.push_str(field);
        }
    }
    output.push('\n');
}

#[cfg(test)]
#[test]
fn spreadsheet_neutralizes_formulas_after_leading_whitespace() {
    let mut output = String::new();
    tsv(
        &mut output,
        [Some("  =1+1"), Some("\t+2+2"), Some("\nplain")],
        true,
    );
    assert_eq!(output, "'  =1+1\t\"'\t+2+2\"\t\"'\nplain\"\n");
}

pub async fn results(State(app): State<App>, Path(slug): Path<String>) -> Result<Response> {
    results_export(&app, app.review_track(&slug)?, false).await
}

pub async fn spreadsheet_results(
    State(app): State<App>,
    Path(slug): Path<String>,
) -> Result<Response> {
    results_export(&app, app.review_track(&slug)?, true).await
}

async fn results_export(app: &App, track: &TrackConfig, spreadsheet: bool) -> Result<Response> {
    let mut output = String::new();
    tsv(&mut output, RESULT_COLUMNS.iter().copied().map(Some), false);
    for row in app.store.public_results(track, None, 0).await? {
        tsv(&mut output, row.iter().map(Option::as_deref), spreadsheet);
    }
    let mut response = (
        [
            (
                header::CONTENT_TYPE,
                "text/tab-separated-values; charset=utf-8",
            ),
            (
                header::CONTENT_DISPOSITION,
                if spreadsheet {
                    "attachment; filename=\"results.spreadsheet.tsv\""
                } else {
                    "attachment; filename=\"results.tsv\""
                },
            ),
        ],
        output,
    )
        .into_response();
    if spreadsheet {
        response.headers_mut().insert(
            "x-nexus-export",
            "Spreadsheet-safe: formula-leading cells are prefixed with an apostrophe"
                .parse()
                .expect("static header"),
        );
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::{App, Home, tsv};
    use crate::db::MemoryStore;
    use askama::Template;
    use nexus_core::NexusConfig;
    use std::sync::Arc;

    #[test]
    fn family_navigation_is_only_for_public_pages_of_the_exact_publisher() {
        for (org, private, family) in [
            (None, false, false),
            (Some("https://beloda.co.example"), false, false),
            (Some("https://beloda.co"), true, false),
            (Some("https://beloda.co"), false, true),
        ] {
            let mut config = NexusConfig::default();
            config.site.org_url = org.map(str::to_owned);
            let app = App::new_static(Arc::new(MemoryStore::default()), config).unwrap();
            let html = Home {
                page: app.page("", "/", "", "").private(private),
                counts: [("Subjects", 0), ("Assets", 0), ("Bundles", 0)],
                plot: String::new(),
            }
            .render()
            .unwrap();
            assert_eq!(html.contains("Explore Beloda"), family);
            assert_eq!(html.contains("https://beloda.co/projects/"), family);
            assert!(!html.contains("Narrow the results with Search"));
        }
    }

    #[test]
    fn spreadsheet_prefixes_do_not_change_raw_tsv() {
        let fields = ["=1+1", "+1", "-1", "@cell", "\t1", "\r1", ""];
        let mut raw = String::new();
        let mut safe = String::new();
        tsv(&mut raw, fields.into_iter().map(Some).chain([None]), false);
        tsv(&mut safe, fields.into_iter().map(Some).chain([None]), true);
        assert_eq!(raw, "=1+1\t+1\t-1\t@cell\t\"\t1\"\t\"\r1\"\t\"\"\t\n");
        assert_eq!(
            safe,
            "'=1+1\t'+1\t'-1\t'@cell\t\"'\t1\"\t\"'\r1\"\t\"\"\t\n"
        );
    }
}
