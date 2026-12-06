//! Serializable view models. Text is plain text unless represented by `TrustedSvg`.

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReviewOverview {
    pub title: String,
    pub subtitle: String,
    pub badge: String,
    pub summary_cards: Vec<SummaryCard>,
    pub metadata: Vec<(String, String)>,
    pub advisories: Vec<Advisory>,
    pub tabs: Vec<FilterTab>,
    pub status_facets: Vec<FacetCount>,
    pub tag_facets: Vec<FacetCount>,
    pub columns: Vec<ColumnDef>,
    pub has_groups: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SummaryCard {
    pub label: String,
    pub value: String,
    pub tone: StatusTone,
    pub detail: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Advisory {
    pub tone: AdvisoryTone,
    pub title: String,
    pub message: String,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub enum AdvisoryTone {
    Info,
    Warning,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FilterTab {
    pub id: String,
    pub label: String,
    pub count: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FacetCount {
    pub value: String,
    pub count: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ColumnDef {
    pub key: String,
    pub label: String,
    pub tooltip: Option<String>,
    pub unit: Option<String>,
    pub numeric: bool,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub enum StatusTone {
    Good,
    Warn,
    Bad,
    Neutral,
}

impl StatusTone {
    pub const fn css_class(self) -> &'static str {
        match self {
            Self::Good => "good",
            Self::Warn => "warn",
            Self::Bad => "bad",
            Self::Neutral => "neutral",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StatusBadge {
    pub label: String,
    pub tone: StatusTone,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TagBadge {
    pub text: String,
    pub emphasized: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MetricCell {
    pub display: String,
    pub sort_value: Option<f64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ItemQuery {
    pub tab: Option<String>,
    pub status: Option<String>,
    pub tag: Option<String>,
    pub q: Option<String>,
    pub sort: Option<String>,
    pub dir: Option<SortDir>,
    pub page: Option<usize>,
    pub per_page: Option<usize>,
}

impl ItemQuery {
    pub fn page(&self) -> usize {
        self.page.unwrap_or(1).max(1)
    }

    pub fn per_page(&self) -> usize {
        self.per_page.unwrap_or(100).clamp(1, 500)
    }

    pub fn sort_key(&self) -> &str {
        self.sort
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("id")
    }

    /// Encode nonempty values, omitting default pagination. Does not include `?`.
    pub fn to_query_string(&self) -> String {
        let page = self.page().to_string();
        let per_page = self.per_page().to_string();
        [
            ("tab", self.tab.as_deref()),
            ("status", self.status.as_deref()),
            ("tag", self.tag.as_deref()),
            ("q", self.q.as_deref()),
            ("sort", self.sort.as_deref()),
            ("dir", self.dir.map(SortDir::as_str)),
            ("page", (page != "1").then_some(page.as_str())),
            ("per_page", (per_page != "100").then_some(per_page.as_str())),
        ]
        .into_iter()
        .filter_map(|(key, value)| {
            Some(format!(
                "{key}={}",
                url_encode(value.filter(|v| !v.is_empty())?)
            ))
        })
        .collect::<Vec<_>>()
        .join("&")
    }
}

pub(crate) fn url_encode(value: &str) -> String {
    use std::fmt::Write as _;
    let mut encoded = String::new();
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(b));
        } else {
            let _ = write!(encoded, "%{b:02X}");
        }
    }
    encoded
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SortDir {
    #[default]
    Asc,
    Desc,
}

impl SortDir {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Asc => "asc",
            Self::Desc => "desc",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ItemPage {
    pub total: usize,
    pub filtered: usize,
    pub page: usize,
    pub per_page: usize,
    pub total_pages: usize,
    pub items: Vec<ReviewItemRow>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReviewItemRow {
    pub id: String,
    pub title: String,
    pub status: StatusBadge,
    pub origin: Option<String>,
    pub lineage: Vec<String>,
    pub tags: Vec<TagBadge>,
    pub decision_summary: Option<String>,
    /// Same order as `ReviewOverview::columns`.
    pub cells: Vec<MetricCell>,
    pub search_terms: Vec<String>,
    pub tab_ids: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KpiTile {
    pub label: String,
    pub tooltip: Option<String>,
    pub value: String,
    pub unit: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EvidenceBadge {
    pub label: String,
    pub tone: StatusTone,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EvidenceSection {
    pub title: String,
    pub subtitle: Option<String>,
    pub badge: Option<EvidenceBadge>,
    pub items: Vec<(String, String)>,
    pub reasons: Vec<String>,
    pub note: Option<String>,
}

/// A checked plot payload, not a general-purpose SVG sanitizer. The web
/// renderer confines it to an SVG image; never insert it as raw HTML.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct TrustedSvg(String);

#[derive(Debug, thiserror::Error)]
pub enum SvgError {
    #[error("expected an SVG root element")]
    InvalidRoot,
    #[error("SVG contains active content")]
    ActiveContent,
}

impl TryFrom<String> for TrustedSvg {
    type Error = SvgError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::try_new(value)
    }
}

impl TrustedSvg {
    pub fn try_new(svg: String) -> Result<Self, SvgError> {
        let trimmed = svg.trim();
        if !trimmed.strip_prefix("<svg").is_some_and(|rest| {
            rest.starts_with('>') || rest.starts_with(|c: char| c.is_ascii_whitespace())
        }) || !trimmed.ends_with("</svg>")
        {
            return Err(SvgError::InvalidRoot);
        }
        let lower = trimmed.to_ascii_lowercase();
        if [
            "<script",
            "</script",
            "<foreignobject",
            "javascript:",
            "vbscript:",
            "data:text/html",
        ]
        .iter()
        .any(|token| lower.contains(token))
            || lower.as_bytes().iter().enumerate().any(|(i, b)| {
                if *b != b'o'
                    || i == 0
                    || !matches!(
                        lower.as_bytes()[i - 1],
                        b' ' | b'\t' | b'\r' | b'\n' | b'\x0c' | b'/' | b':'
                    )
                {
                    return false;
                }
                lower[i..].strip_prefix("on").is_some_and(|rest| {
                    let name = rest.trim_start_matches(|c: char| c.is_ascii_lowercase());
                    name.len() < rest.len() && name.trim_start().starts_with('=')
                })
            })
        {
            return Err(SvgError::ActiveContent);
        }
        Ok(Self(svg))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PlotPanel {
    pub title: String,
    pub caption_left: Option<String>,
    pub caption_center: Option<String>,
    pub caption_right: Option<String>,
    pub wide: bool,
    pub svg: Option<TrustedSvg>,
    pub empty_label: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MetricGroup {
    pub title: String,
    pub subtitle: Option<String>,
    pub rows: Vec<(String, String)>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReviewItemDetail {
    pub id: String,
    pub title: String,
    pub status: StatusBadge,
    pub origin: Option<String>,
    pub lineage: Vec<String>,
    pub tags: Vec<TagBadge>,
    pub note: Option<String>,
    pub prev_id: Option<String>,
    pub next_id: Option<String>,
    /// One-based position and total in the filtered/sorted results.
    pub position: Option<(usize, usize)>,
    pub kpis: Vec<KpiTile>,
    pub evidence_sections: Vec<EvidenceSection>,
    pub plots: Vec<PlotPanel>,
    pub metric_groups: Vec<MetricGroup>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReviewGroup {
    pub id: String,
    pub target_item_id: String,
    pub member_ids: Vec<String>,
    pub status: StatusBadge,
    pub provenance: Vec<String>,
    pub summary: Option<String>,
    pub reasons: Vec<String>,
}
