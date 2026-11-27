#[cfg(any(feature = "brick-audit", feature = "brick-dandi"))]
use crate::json::parse_json_artifact_with_limit;
#[cfg(feature = "brick-audit")]
use crate::{AuditTrackSpec, json::JsonValue};
use crate::{Error, json::parse_upload};
#[cfg(any(feature = "brick-audit", feature = "brick-dandi"))]
use crate::{
    json::{MAX_MANIFEST_BYTES, canonical_json_bytes_limit},
    parse_json, sha256,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
#[cfg(feature = "brick-dandi")]
use serde_json::Map;
use serde_json::Value;
use std::collections::BTreeMap;
#[cfg(feature = "brick-dandi")]
use std::collections::{HashMap, HashSet};
#[cfg(any(feature = "brick-dandi", feature = "brick-disclosure"))]
use std::sync::LazyLock;

pub const FILE_LIMIT: usize = 16 * 1024 * 1024;
pub const BUNDLE_LIMIT: usize = 32 * 1024 * 1024;
pub const WIRE_LIMIT: usize = (BUNDLE_LIMIT * 4).div_ceil(3) + 1024 * 1024;
#[cfg(feature = "brick-dandi")]
pub const REVIEW_SCHEMA: &str = include_str!("../../../schemas/review-1.json");
#[cfg(feature = "brick-dandi")]
pub const DANDISET_SCHEMA: &str = include_str!("../../../schemas/dandiset-1.json");
#[cfg(feature = "brick-disclosure")]
pub const FEEDBACK_SCHEMA: &str = include_str!("../../../schemas/feedback-1.json");

#[cfg(any(feature = "brick-dandi", feature = "brick-disclosure"))]
fn validator(schema: &Value) -> jsonschema::Validator {
    jsonschema::options()
        .should_validate_formats(true)
        .build(schema)
        .expect("embedded schema")
}
#[cfg(any(feature = "brick-dandi", feature = "brick-disclosure"))]
fn embedded_validator(schema: &str) -> jsonschema::Validator {
    validator(&serde_json::from_str(schema).expect("embedded schema JSON"))
}
#[cfg(feature = "brick-dandi")]
static REVIEW: LazyLock<jsonschema::Validator> =
    LazyLock::new(|| embedded_validator(REVIEW_SCHEMA));
#[cfg(feature = "brick-dandi")]
static DANDISET: LazyLock<jsonschema::Validator> =
    LazyLock::new(|| embedded_validator(DANDISET_SCHEMA));
#[cfg(feature = "brick-disclosure")]
static FEEDBACK: LazyLock<jsonschema::Validator> =
    LazyLock::new(|| embedded_validator(FEEDBACK_SCHEMA));
#[cfg(feature = "brick-disclosure")]
static SUBJECT_FEEDBACK: LazyLock<jsonschema::Validator> = LazyLock::new(|| {
    let mut schema: Value = serde_json::from_str(FEEDBACK_SCHEMA).expect("embedded schema JSON");
    let properties = schema["properties"]
        .as_object_mut()
        .expect("schema properties");
    properties.remove("dandiset_id");
    properties.insert(
        "subject_id".into(),
        serde_json::json!({
            "type": "string", "minLength": 1, "maxLength": 255, "pattern": "\\S"
        }),
    );
    for name in schema["required"]
        .as_array_mut()
        .expect("schema required fields")
    {
        if name == "dandiset_id" {
            *name = Value::String("subject_id".into());
        }
    }
    validator(&schema)
});

#[cfg(any(feature = "brick-dandi", feature = "brick-disclosure"))]
pub(crate) fn schema(document: &Value, name: &'static str) -> Result<(), Error> {
    let schema = match name {
        #[cfg(feature = "brick-dandi")]
        "review" => &*REVIEW,
        #[cfg(feature = "brick-dandi")]
        "dandiset" => &*DANDISET,
        #[cfg(feature = "brick-disclosure")]
        "feedback" if document.get("subject_id").is_some() => &*SUBJECT_FEEDBACK,
        #[cfg(feature = "brick-disclosure")]
        "feedback" => &*FEEDBACK,
        _ => unreachable!(),
    };
    // Phase 1 uses Python int, not mathematically integral JSON floats. The
    // checks below cover typed integer fields separately; open metadata is opaque.
    if !schema.is_valid(document) {
        return Err(Error::Schema(name));
    }
    Ok(())
}

pub(crate) fn require(ok: bool, reason: &'static str) -> Result<(), Error> {
    if ok {
        Ok(())
    } else {
        Err(Error::Invalid(reason))
    }
}

#[cfg(feature = "brick-dandi")]
pub fn valid_dandiset(id: &str) -> bool {
    id.len() == 6 && id.bytes().all(|b| b.is_ascii_digit())
}

pub fn valid_sha(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn valid_path(path: &str) -> bool {
    !path.bytes().any(|b| b.is_ascii_control() || b == b'\\')
        && !matches!(path.as_bytes(), [drive, b':', ..] if drive.is_ascii_alphabetic())
        && path.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

#[cfg(any(
    feature = "brick-audit",
    feature = "brick-dandi",
    feature = "brick-disclosure"
))]
pub(crate) fn pg_text(value: &Value) -> Result<(), Error> {
    fn contains_nul(value: &Value) -> bool {
        match value {
            Value::String(s) => s.contains('\0'),
            Value::Object(m) => m.iter().any(|(k, v)| k.contains('\0') || contains_nul(v)),
            Value::Array(items) => items.iter().any(contains_nul),
            _ => false,
        }
    }
    require(
        !contains_nul(value),
        "NUL is not supported in projected documents",
    )
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    pub path: String,
    pub kind: String,
    pub sha256: String,
    pub size_bytes: u64,
}

pub type Files = BTreeMap<String, Vec<u8>>;

#[derive(Clone)]
pub struct Upload {
    pub doc: Value,
    pub files: Files,
}

impl Upload {
    pub fn from_wire(raw: &[u8], key: &str) -> Result<Self, Error> {
        if raw.len() > WIRE_LIMIT {
            return Err(Error::TooLarge);
        }
        let Value::Object(mut payload) = parse_upload(raw, key)? else {
            return Err(Error::Invalid("upload must be an object"));
        };
        require(
            payload.len() == 2,
            "upload must contain a document and files",
        )?;
        let doc = payload
            .remove(key)
            .ok_or(Error::Invalid("missing upload document"))?;
        let Value::Object(encoded) = payload
            .remove("files")
            .ok_or(Error::Invalid("missing files"))?
        else {
            return Err(Error::Invalid("files must be a path-to-base64 map"));
        };
        let mut total = 0;
        let mut files = BTreeMap::new();
        for (path, value) in encoded {
            require(valid_path(&path), "unsafe artifact path")?;
            let encoded = value
                .as_str()
                .ok_or(Error::Invalid("expected a base64 string"))?;
            if encoded.len() > FILE_LIMIT.div_ceil(3) * 4 {
                return Err(Error::TooLarge);
            }
            let bytes = STANDARD
                .decode(encoded)
                .map_err(|_| Error::Invalid("invalid base64"))?;
            total += bytes.len();
            if bytes.len() > FILE_LIMIT || total > BUNDLE_LIMIT {
                return Err(Error::TooLarge);
            }
            files.insert(path, bytes);
        }
        Ok(Self { doc, files })
    }

    #[cfg(any(feature = "brick-audit", feature = "brick-dandi"))]
    fn canonicalize(&mut self) -> Result<Vec<u8>, Error> {
        let canonical = canonical_json_bytes_limit(&self.doc, MAX_MANIFEST_BYTES)?;
        // Persist canonical numeric values instead of a caller's spelling, which
        // may underflow as a Python float but still overflow PostgreSQL NUMERIC.
        self.doc = parse_json(&canonical)?;
        Ok(canonical)
    }

    #[cfg(any(feature = "brick-audit", feature = "brick-dandi"))]
    fn verify(&self, id: &str, listed: &[Artifact], canonical: &[u8]) -> Result<(), Error> {
        require(valid_sha(id), "invalid content identifier")?;
        let mut total = canonical.len();
        require(
            !listed.is_empty() && listed.windows(2).all(|w| w[0].path < w[1].path),
            "files must be unique and sorted by path",
        )?;
        require(
            self.files.len() == listed.len(),
            "unlisted or missing files",
        )?;
        for file in listed {
            require(
                valid_path(&file.path) && !file.path.contains(':') && valid_sha(&file.sha256),
                "invalid artifact path or hash",
            )?;
            let bytes = self
                .files
                .get(&file.path)
                .ok_or(Error::Invalid("missing listed artifact"))?;
            total += bytes.len();
            if bytes.len() > FILE_LIMIT
                || file.size_bytes > FILE_LIMIT as u64
                || total > BUNDLE_LIMIT
            {
                return Err(Error::TooLarge);
            }
            if bytes.len() as u64 != file.size_bytes || sha256(bytes) != file.sha256 {
                return Err(Error::Conflict);
            }
        }
        if sha256(canonical) != id {
            return Err(Error::Conflict);
        }
        std::str::from_utf8(
            self.files
                .get("report.md")
                .ok_or(Error::Invalid("missing report.md"))?,
        )
        .map_err(|_| Error::Invalid("report.md must be UTF-8"))?;
        Ok(())
    }
}

#[cfg(feature = "brick-dandi")]
#[derive(Debug, Clone, Deserialize)]
pub struct ReviewDocument {
    pub dandiset: ReviewDandiset,
    pub asset_selection: AssetSelection,
    pub assets: Vec<ReviewAsset>,
    pub files: Vec<Artifact>,
    pub findings: Vec<Finding>,
    pub improvements: Vec<Improvement>,
    pub supersedes: Option<String>,
}

#[cfg(feature = "brick-dandi")]
#[derive(Debug, Clone, Deserialize)]
pub struct ReviewDandiset {
    pub id: String,
    pub version: String,
}

#[cfg(feature = "brick-dandi")]
#[derive(Debug, Clone, Deserialize)]
pub struct AssetSelection {
    pub n_assets_total: i64,
    pub n_nwb_assets: Option<i64>,
    pub policy: String,
    pub scope: Option<String>,
}

#[cfg(feature = "brick-dandi")]
#[derive(Debug, Clone, Deserialize)]
pub struct ReviewAsset {
    pub asset_id: String,
    pub path: String,
    pub size_bytes: i64,
    pub encoding: String,
    pub open_status: String,
    pub evidence_level: Option<String>,
    pub pin_verification: String,
}

#[cfg(feature = "brick-subject-review")]
#[derive(Debug, Clone, Deserialize)]
pub struct Finding {
    pub id: String,
    pub asset_id: Option<String>,
    pub human_verified: bool,
    pub code: String,
    pub metric: Option<String>,
    pub n_units: Option<i64>,
    #[serde(default)]
    pub unit_ids: Vec<UnitId>,
    #[serde(default)]
    pub evidence: Vec<Evidence>,
}

#[cfg(feature = "brick-subject-review")]
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum UnitId {
    Integer(i64),
    String(String),
}

#[cfg(feature = "brick-subject-review")]
#[derive(Debug, Clone, Deserialize)]
pub struct Evidence {
    pub artifact_sha256: String,
    pub pointer: String,
}

#[cfg(feature = "brick-subject-review")]
#[derive(Debug, Clone, Deserialize)]
pub struct Improvement {
    pub id: String,
    pub asset_id: Option<String>,
    pub addresses: Vec<String>,
    pub deliverable_sha256: Option<String>,
    pub n_units: Option<i64>,
}

#[cfg(feature = "brick-dandi")]
pub struct ReviewBundle {
    pub id: String,
    pub review: ReviewDocument,
    pub upload: Upload,
    canonical_json: String,
}

#[cfg(feature = "brick-dandi")]
fn check_counts(row: &Value, asset: &ReviewAsset) -> Result<(), Error> {
    let count = |key: &str| row[key].as_i64();
    for key in [
        "n_channels",
        "units_before",
        "good_before",
        "mua_before",
        "noise_before",
        "unlabeled_before",
        "units_after",
        "good_after",
        "mua_after",
        "noise_after",
        "n_merges",
        "n_splits",
        "n_removed",
        "n_relabelled",
        "n_rp_contaminated",
        "n_good_rp_contaminated",
        "n_rp_screened",
        "n_good_rp_screened",
        "n_isi_rate_flagged",
        "n_low_presence",
        "n_unstable",
        "n_amp_cutoff",
        "n_noise_as_good",
        "nwbi_critical",
        "nwbi_violation",
        "nwbi_suggestion",
    ] {
        require(
            row[key].is_null() || count(key).is_some_and(|v| v >= 0),
            "count must be a nonnegative INT64",
        )?;
    }
    for (total, labels, exact) in [
        (
            "units_before",
            &[
                "good_before",
                "mua_before",
                "noise_before",
                "unlabeled_before",
            ][..],
            true,
        ),
        (
            "units_after",
            &["good_after", "mua_after", "noise_after"][..],
            false,
        ),
    ] {
        if let Some(total) = count(total) {
            let values: Vec<_> = labels
                .iter()
                .filter_map(|k| count(k).map(i128::from))
                .collect();
            let sum: i128 = values.iter().sum();
            require(
                sum <= i128::from(total)
                    && (!exact || labels.len() != values.len() || sum == i128::from(total)),
                "label counts inconsistent with unit total",
            )?;
        }
    }
    for (k, limits) in [
        (
            "n_good_rp_contaminated",
            &["good_before", "n_rp_contaminated", "units_before"][..],
        ),
        (
            "n_good_rp_screened",
            &["good_before", "n_rp_screened", "units_before"][..],
        ),
        ("n_noise_as_good", &["good_before"][..]),
    ] {
        if let Some(n) = count(k) {
            require(
                limits
                    .iter()
                    .filter_map(|k| count(k))
                    .all(|limit| n <= limit),
                "QC count exceeds its denominator",
            )?;
        }
    }
    if let Some(total) = count("units_before") {
        require(
            [
                "n_rp_contaminated",
                "n_rp_screened",
                "n_low_presence",
                "n_unstable",
                "n_amp_cutoff",
                "n_isi_rate_flagged",
            ]
            .iter()
            .filter_map(|k| count(k))
            .all(|n| n <= total),
            "QC count exceeds unit total",
        )?;
    }
    for key in ["duration_s", "sample_rate_hz", "analysis_sample_rate_hz"] {
        require(
            row[key].is_null() || row[key].as_f64().is_some_and(|v| v > 0.0),
            "measured recording metric must be positive",
        )?;
    }
    let level = asset.evidence_level.as_deref();
    if asset.open_status != "ok" || level.is_none() {
        require(
            [
                "duration_s",
                "sample_rate_hz",
                "n_low_presence",
                "n_amp_cutoff",
            ]
            .iter()
            .all(|k| row[k].is_null()),
            "recording metrics require open evidence",
        )?;
    }
    require(
        row["n_low_presence"].is_null() || !row["duration_s"].is_null(),
        "presence needs measured duration",
    )?;
    require(
        !matches!(level, Some("spike_times" | "waveforms"))
            || (row["duration_s"].is_null() && row["sample_rate_hz"].is_null()),
        "native recording required",
    )?;
    require(
        level != Some("spike_times") || row["n_amp_cutoff"].is_null(),
        "amplitude data required",
    )
}

#[cfg(feature = "brick-dandi")]
impl ReviewBundle {
    pub fn canonical_json(&self) -> &str {
        &self.canonical_json
    }

    pub fn validate(id: &str, mut upload: Upload) -> Result<Self, Error> {
        let canonical = upload.canonicalize()?;
        schema(&upload.doc, "review")?;
        pg_text(&upload.doc)?;
        let review: ReviewDocument = serde_json::from_value(upload.doc.clone())?;
        let doc = &upload.doc;
        let mut ids = HashSet::new();
        let mut paths = HashSet::new();
        let mut nwb_count = 0i64;
        for (row, asset) in doc["assets"]
            .as_array()
            .expect("validated schema")
            .iter()
            .zip(&review.assets)
        {
            require(
                !asset.asset_id.contains('\0')
                    && ids.insert(asset.asset_id.as_str())
                    && valid_path(&asset.path)
                    && paths.insert(asset.path.as_str()),
                "duplicate asset or unsafe asset path",
            )?;
            check_counts(row, asset)?;
            let path = asset.path.to_ascii_lowercase();
            let mime = row["media_type"]
                .as_str()
                .unwrap_or("")
                .split(';')
                .next()
                .unwrap_or("");
            let nwb = path.ends_with(".nwb")
                || path.ends_with(".nwb.zarr")
                || mime.to_ascii_lowercase().contains("nwb");
            nwb_count += i64::from(nwb);
            require(
                row["is_nwb"]
                    .as_bool()
                    .is_none_or(|declared| declared == nwb),
                "is_nwb disagrees with path or media type",
            )?;
            if let Some(locator) = row["locator"]
                .as_str()
                .and_then(|v| v.strip_prefix("dandi://dandi/"))
            {
                require(
                    locator.split_once('/').is_some_and(|(pin, path)| {
                        pin == format!("{}@{}", review.dandiset.id, review.dandiset.version)
                            && !path.contains(['?', '#'])
                            && percent_encoding::percent_decode_str(path)
                                .decode_utf8()
                                .is_ok_and(|s| s == asset.path)
                    }),
                    "locator does not match pinned asset",
                )?;
            }
            if let Some(url) = row["download_url"].as_str() {
                require(
                    url == format!(
                        "https://api.dandiarchive.org/api/assets/{}/download/",
                        asset.asset_id
                    ),
                    "download URL does not match asset",
                )?;
            }
            if review.dandiset.version == "draft" {
                require(
                    if asset.encoding == "zarr" {
                        asset.pin_verification == "api_postcheck"
                            && row["zarr_id"].is_string()
                            && row["zarr_checksum"].is_string()
                    } else {
                        matches!(
                            asset.pin_verification.as_str(),
                            "local_checksum" | "api_postcheck"
                        ) && row["sha256"].is_string()
                    },
                    "draft asset has no verified immutable pin",
                )?;
            }
        }
        let selection = &review.asset_selection;
        let nwb_only = selection.scope.as_deref() == Some("nwb");
        require(
            selection
                .n_nwb_assets
                .is_none_or(|n| nwb_count <= n && n <= selection.n_assets_total)
                && (!nwb_only
                    || (selection.n_nwb_assets.is_some() && nwb_count as usize == ids.len())),
            "invalid NWB selection counts",
        )?;
        let selected = if nwb_only {
            selection.n_nwb_assets.unwrap_or(0)
        } else {
            selection.n_assets_total
        };
        require(
            ids.len() as i64 <= selected
                && (selection.policy != "all" || ids.len() as i64 == selected),
            "asset count does not match selection",
        )?;
        for model in doc["models"].as_array().expect("validated schema") {
            for field in ["turns", "input_tokens", "output_tokens"] {
                require(
                    model[field].is_null() || model[field].as_i64().is_some_and(|v| v >= 0),
                    "invalid model count",
                )?;
            }
        }
        require(
            review
                .files
                .iter()
                .all(|f| f.path == "report.md" || f.path.starts_with("artifacts/")),
            "artifact lies outside artifacts/",
        )?;
        upload.verify(id, &review.files, &canonical)?;
        let mut evidence = HashMap::<&str, Vec<&Artifact>>::new();
        for file in &review.files {
            evidence.entry(&file.sha256).or_default().push(file);
        }
        let mut findings = HashSet::new();
        let mut cache = HashMap::new();
        for f in &review.findings {
            require(
                findings.insert(f.id.as_str())
                    && f.asset_id.as_deref().is_none_or(|id| ids.contains(id)),
                "duplicate finding ID or unknown asset",
            )?;
            if let Some(metric) = &f.metric {
                require(
                    match f.code.as_str() {
                        "qc.refractory_contamination" => metric == "rpv_post_lo95",
                        "qc.refractory_screening" => {
                            matches!(metric.as_str(), "srp_contamination" | "isi_violation_ratio")
                        }
                        _ => true,
                    },
                    "finding metric disagrees with code",
                )?;
            }
            for e in &f.evidence {
                let mut resolved = false;
                for file in evidence
                    .get(e.artifact_sha256.as_str())
                    .into_iter()
                    .flatten()
                {
                    let metadata = cache
                        .entry(file.path.as_str())
                        .or_insert_with(|| EvidenceIndex::new(file, &upload.files[&file.path]));
                    if metadata.resolves(&e.pointer) {
                        resolved = true;
                        break;
                    }
                }
                require(resolved, "evidence pointer does not resolve in bundle")?;
            }
        }
        let mut improvements = HashSet::new();
        for i in &review.improvements {
            require(
                improvements.insert(i.id.as_str())
                    && i.asset_id.as_deref().is_none_or(|id| ids.contains(id))
                    && i.addresses.iter().all(|f| findings.contains(f.as_str()))
                    && i.deliverable_sha256
                        .as_deref()
                        .is_none_or(|h| evidence.contains_key(h)),
                "duplicate improvement ID or unknown reference",
            )?;
        }
        Ok(Self {
            id: id.to_owned(),
            review,
            upload,
            canonical_json: String::from_utf8(canonical).expect("canonical JSON is UTF-8"),
        })
    }
}

#[cfg(feature = "brick-dandi")]
enum EvidenceIndex {
    Json(Value),
    Text(usize, HashSet<String>),
    Invalid,
}

#[cfg(feature = "brick-dandi")]
impl EvidenceIndex {
    fn new(file: &Artifact, bytes: &[u8]) -> Self {
        let path = file.path.to_ascii_lowercase();
        let html = path.ends_with(".html") || file.kind == "report_html";
        let qc = matches!(file.kind.as_str(), "cluster_qc_before" | "cluster_qc_after");
        if !html
            && (path.ends_with(".json")
                || qc
                || matches!(
                    file.kind.as_str(),
                    "describe_json" | "curation" | "nwb_inspector"
                ))
        {
            if let Ok(doc) = parse_json_artifact_with_limit(bytes, FILE_LIMIT) {
                return Self::Json(doc);
            }
            if qc
                && let Ok(text) = std::str::from_utf8(bytes)
                && let Ok(doc) = parse_json_artifact_with_limit(&legacy_qc_json(text), FILE_LIMIT)
            {
                return Self::Json(doc);
            }
            return Self::Invalid;
        }
        let Ok(text) = std::str::from_utf8(bytes) else {
            return Self::Invalid;
        };
        let lines = text
            .split_terminator([
                '\n', '\r', '\u{000b}', '\u{000c}', '\u{001c}', '\u{001d}', '\u{001e}', '\u{0085}',
                '\u{2028}', '\u{2029}',
            ])
            .count()
            - text.match_indices("\r\n").count();
        Self::Text(lines, if html { html_ids(text) } else { HashSet::new() })
    }

    fn resolves(&self, pointer: &str) -> bool {
        match self {
            Self::Json(doc) => {
                pointer.starts_with('/')
                    && pointer
                        .split('~')
                        .skip(1)
                        .all(|s| s.starts_with(['0', '1']))
                    && doc.pointer(pointer).is_some()
            }
            Self::Text(lines, anchors) => {
                if let Some(anchor) = pointer.strip_prefix('#') {
                    return anchors.contains(anchor);
                }
                let Some(first) = pointer.strip_prefix('L') else {
                    return false;
                };
                let (start, end) = first.split_once("-L").unwrap_or((first, first));
                let line = |s: &str| {
                    (!s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit()))
                        .then(|| s.parse::<usize>().ok())
                        .flatten()
                };
                matches!((line(start), line(end)), (Some(a), Some(b)) if a <= b && b <= *lines)
            }
            Self::Invalid => false,
        }
    }
}

#[cfg(feature = "brick-dandi")]
fn legacy_qc_json(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut iter = text.bytes().enumerate().peekable();
    let mut quoted = false;
    while let Some((i, b)) = iter.next() {
        if b == b'"' {
            quoted = !quoted;
        }
        if quoted && b == b'\\' {
            out.push(b);
            if let Some((_, escaped)) = iter.next() {
                out.push(escaped);
            }
            continue;
        }
        if !quoted
            && let Some(token) = ["NaN", "Infinity", "-Infinity"]
                .into_iter()
                .find(|v| text.as_bytes()[i..].starts_with(v.as_bytes()))
        {
            out.extend_from_slice(b"null");
            for _ in 1..token.len() {
                iter.next();
            }
        } else {
            out.push(b);
        }
    }
    out
}

#[cfg(feature = "brick-dandi")]
fn html_ids(text: &str) -> HashSet<String> {
    use html5ever::tokenizer::{BufferQueue, Token, TokenSink, TokenSinkResult, Tokenizer};
    struct Ids(std::cell::RefCell<HashSet<String>>);
    impl TokenSink for Ids {
        type Handle = ();
        fn process_token(&self, token: Token, _: u64) -> TokenSinkResult<()> {
            use html5ever::tokenizer::{TagKind, states::RawKind};
            if let Token::TagToken(tag) = token
                && tag.kind == TagKind::StartTag
            {
                for attr in tag.attrs {
                    if &*attr.name.local == "id" {
                        self.0.borrow_mut().insert(attr.value.to_string());
                    }
                }
                return match &*tag.name {
                    "script" => TokenSinkResult::RawData(RawKind::ScriptData),
                    "style" => TokenSinkResult::RawData(RawKind::Rawtext),
                    "textarea" | "title" => TokenSinkResult::RawData(RawKind::Rcdata),
                    _ => TokenSinkResult::Continue,
                };
            }
            TokenSinkResult::Continue
        }
    }
    let tokenizer = Tokenizer::new(Ids(Default::default()), Default::default());
    let buffer = BufferQueue::default();
    buffer.push_back(text.into());
    let _ = tokenizer.feed(&buffer);
    tokenizer.end();
    tokenizer.sink.0.into_inner()
}

#[cfg(feature = "brick-dandi")]
#[derive(Debug, Clone)]
pub struct DandisetMetadata {
    pub id: String,
    pub doc: Value,
}

#[cfg(feature = "brick-dandi")]
impl DandisetMetadata {
    pub fn validate(id: &str, doc: Value) -> Result<Self, Error> {
        canonical_json_bytes_limit(&doc, MAX_MANIFEST_BYTES)?;
        schema(&doc, "dandiset")?;
        require(
            valid_dandiset(id) && doc["dandiset_id"] == id,
            "Dandiset identifier does not match",
        )?;
        if let Some(rows) = doc["assets"].as_array() {
            for row in rows {
                require(
                    row["path"].as_str().is_some_and(valid_path)
                        && row["size_bytes"].as_i64().is_some_and(|n| n >= 0),
                    "invalid Dandiset asset path or size",
                )?;
            }
        }
        if let Some(summary) = doc["assets_summary"].as_object() {
            require(
                ["n_assets_total", "n_nwb_assets", "total_size_bytes"]
                    .iter()
                    .all(|k| summary[*k].as_i64().is_some_and(|n| n >= 0))
                    && summary["encodings"].as_object().is_some_and(|encodings| {
                        encodings.iter().all(|(key, value)| {
                            matches!(key.as_str(), "hdf5" | "zarr" | "other")
                                && value.as_i64().is_some_and(|n| n >= 0)
                        })
                    }),
                "invalid Dandiset summary counts",
            )?;
        }
        Ok(Self {
            id: id.to_owned(),
            doc,
        })
    }
}

#[cfg(feature = "brick-dandi")]
pub fn merge_unique_metadata(old: &Value, new: &mut Value) {
    fn merge(old: &Map<String, Value>, new: &mut Map<String, Value>) {
        for (key, val) in old {
            if let Some(incoming) = new.get_mut(key) {
                if let (Some(old), Some(new)) = (val.as_object(), incoming.as_object_mut()) {
                    merge(old, new);
                }
            } else {
                new.insert(key.clone(), val.clone());
            }
        }
    }
    if let (Some(old), Some(new)) = (
        old["unique_metadata"].as_object(),
        new["unique_metadata"].as_object_mut(),
    ) {
        merge(old, new);
    }
}

#[cfg(feature = "brick-audit")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditManifest {
    pub schema_version: String,
    pub title: String,
    pub created_at: String,
    pub files: Vec<Artifact>,
    #[serde(skip_deserializing)]
    pub unique_metadata: Option<JsonValue>,
}

#[cfg(feature = "brick-audit")]
#[derive(Debug)]
pub enum MetricTable {
    Csv {
        headers: Vec<String>,
        rows: Vec<Vec<String>>,
    },
    Json(Value),
}

#[cfg(feature = "brick-audit")]
impl MetricTable {
    /// Parse a configured metric artifact using the audit upload contract.
    pub fn parse(path: &str, bytes: &[u8]) -> Result<Self, Error> {
        if !path.ends_with(".csv") {
            return Ok(Self::Json(parse_json_artifact_with_limit(
                bytes, FILE_LIMIT,
            )?));
        }
        let mut reader = csv::Reader::from_reader(bytes);
        let invalid_csv = |_| Error::Invalid("invalid audit CSV metric table");
        let headers: Vec<_> = reader
            .headers()
            .map_err(invalid_csv)?
            .iter()
            .map(str::to_owned)
            .collect();
        require(!headers.is_empty(), "missing audit CSV headers")?;
        let mut rows = Vec::new();
        // Bound allocations for small, delimiter-heavy input.
        let mut cells = headers.len();
        for row in reader.records() {
            let row = row.map_err(invalid_csv)?;
            cells += row.len();
            if cells > 250_000 {
                return Err(Error::TooLarge);
            }
            rows.push(row.iter().map(str::to_owned).collect());
        }
        if cells > 250_000 {
            return Err(Error::TooLarge);
        }
        Ok(Self::Csv { headers, rows })
    }
}

#[cfg(feature = "brick-audit")]
pub struct AuditBundle {
    pub id: String,
    pub manifest: AuditManifest,
    pub upload: Upload,
    pub metrics: BTreeMap<String, MetricTable>,
    canonical_json: String,
}

/// Source compatibility for consumers migrating to track-aware validation.
#[cfg(feature = "brick-audit")]
pub type PhemusBundle = AuditBundle;

#[cfg(feature = "brick-audit")]
impl AuditBundle {
    pub fn canonical_json(&self) -> &str {
        &self.canonical_json
    }

    /// Validates the base audit format with the legacy optional attachment kinds.
    pub fn validate(id: &str, upload: Upload) -> Result<Self, Error> {
        Self::validate_for_track(
            &AuditTrackSpec {
                optional_kinds: ["report_html", "other", "metrics_csv", "metrics_json"]
                    .map(str::to_owned)
                    .into(),
                ..AuditTrackSpec::default()
            },
            id,
            upload,
        )
    }

    pub fn validate_for_track(
        spec: &AuditTrackSpec,
        id: &str,
        mut upload: Upload,
    ) -> Result<Self, Error> {
        spec.validate()
            .map_err(|_| Error::Invalid("invalid audit track specification"))?;
        let canonical = upload.canonicalize()?;
        let doc = upload
            .doc
            .as_object_mut()
            .ok_or(Error::Invalid("expected audit manifest object"))?;
        // Keep the already-validated JSON subtree out of typed Serde decoding.
        let metadata = doc.remove("unique_metadata");
        let mut manifest = AuditManifest::deserialize(&upload.doc)?;
        match metadata {
            None => {}
            Some(metadata @ (Value::Null | Value::Object(_))) => {
                if metadata.is_object() {
                    manifest.unique_metadata = Some(JsonValue(metadata.clone()));
                }
                upload.doc["unique_metadata"] = metadata;
            }
            _ => return Err(Error::Invalid("audit unique_metadata must be an object")),
        }
        require(
            manifest.schema_version == "1" && !manifest.title.trim().is_empty(),
            "invalid audit manifest",
        )?;
        crate::epoch(&manifest.created_at)?;
        pg_text(&upload.doc)?;
        upload.verify(id, &manifest.files, &canonical)?;
        let required: std::collections::HashSet<_> = spec
            .required_files
            .iter()
            .map(String::as_str)
            .filter(|&path| path != "manifest.json")
            .collect();
        let metric_paths: std::collections::HashSet<_> =
            spec.metric_tables.iter().map(String::as_str).collect();
        let optional: std::collections::HashSet<_> =
            spec.optional_kinds.iter().map(String::as_str).collect();
        require(
            required.iter().all(|path| upload.files.contains_key(*path)),
            "missing required audit artifact",
        )?;
        for file in &manifest.files {
            let path = file.path.as_str();
            let kind = file.kind.as_str();
            let allowed = match path {
                "manifest.json" => false,
                "report.md" => kind == "report_md",
                _ if metric_paths.contains(path) => {
                    kind == if path.ends_with(".csv") {
                        "metrics_csv"
                    } else {
                        "metrics_json"
                    }
                }
                _ if required.contains(path) => !kind.trim().is_empty(),
                _ => optional.contains(kind),
            };
            require(allowed, "invalid audit artifact kind or path")?;
        }
        let mut metrics = BTreeMap::new();
        for path in &spec.metric_tables {
            let bytes = upload
                .files
                .get(path)
                .ok_or(Error::Invalid("missing configured audit metric table"))?;
            metrics.insert(path.clone(), MetricTable::parse(path, bytes)?);
        }
        Ok(Self {
            id: id.to_owned(),
            manifest,
            upload,
            metrics,
            canonical_json: String::from_utf8(canonical).expect("canonical JSON is UTF-8"),
        })
    }
}
