use super::{Entry, Principal, Token};
use chrono::{DateTime, Utc};
use serde_json::Value;
use std::borrow::Cow;

pub struct AdminPage<T> {
    pub rows: Vec<T>,
    pub has_next: bool,
}

impl<T> Default for AdminPage<T> {
    fn default() -> Self {
        Self {
            rows: Vec::new(),
            has_next: false,
        }
    }
}

/// The selected track IDs for the entry kind being listed, and normalized filters.
#[derive(Clone, Copy)]
pub struct AdminEntryQuery<'a> {
    pub track_ids: &'a [&'a str],
    pub q: &'a str,
    pub state: &'a str,
    pub page: u32,
    pub page_size: usize,
}

#[derive(Clone, Copy)]
pub struct AdminTokenQuery<'a> {
    pub owner_filter: Option<&'a str>,
    pub q: &'a str,
    pub now: i64,
    pub page: u32,
    pub page_size: usize,
}

pub(super) struct Bounds {
    pub offset: i64,
    pub size: usize,
}

impl Bounds {
    pub fn new(page: u32, size: usize) -> Self {
        let size = size.clamp(1, 100);
        Self {
            offset: i64::from(page) * size as i64,
            size,
        }
    }

    pub fn limit(&self) -> i64 {
        self.size as i64 + 1
    }
    pub fn finish<T>(&self, mut rows: Vec<T>) -> AdminPage<T> {
        let has_next = rows.len() > self.size;
        rows.truncate(self.size);
        AdminPage { rows, has_next }
    }

    pub fn select<T, U>(
        &self,
        rows: impl Iterator<Item = T>,
        copy: impl FnMut(T) -> U,
    ) -> AdminPage<U> {
        let mut rows = rows.skip(usize::try_from(self.offset).unwrap_or(usize::MAX));
        let page = rows.by_ref().take(self.size).map(copy).collect();
        AdminPage {
            rows: page,
            has_next: rows.next().is_some(),
        }
    }
}

pub(super) fn matches(q: &str, fields: impl IntoIterator<Item = impl AsRef<str>>) -> bool {
    q.is_empty()
        || fields
            .into_iter()
            .any(|field| field.as_ref().to_lowercase().contains(q))
}

pub(super) fn entry_state(entry: &Entry) -> &str {
    if entry.published_at.is_some() {
        "published"
    } else {
        &entry.state
    }
}

pub(super) fn entry_sort_key(doc: &Value) -> Option<[i64; 2]> {
    let at = DateTime::parse_from_rfc3339(doc["created_at"].as_str()?).ok()?;
    Some([at.timestamp(), i64::from(at.timestamp_subsec_nanos())])
}

pub(super) fn audit_title(doc: &Value) -> &str {
    doc["title"].as_str().unwrap_or("Audit bundle")
}

pub(crate) fn review_version(doc: &Value) -> Cow<'_, str> {
    match &doc["dandiset"]["version"] {
        Value::Null => "N/A".into(),
        Value::String(s) => s.as_str().into(),
        v => v.to_string().into(),
    }
}

pub(super) fn review_label_prefix(doc: &Value, version: &str) -> String {
    let created = doc["created_at"].as_str().unwrap_or("Date unavailable");
    let date = created.split_once('T').map_or(created, |(date, _)| date);
    format!("{version} · {date} · ")
}

pub(crate) fn review_label(doc: &Value, version: &str, published: bool) -> String {
    let mut label = review_label_prefix(doc, version);
    label.push_str(if published { "Published" } else { "Private" });
    label
}

pub(super) fn principal_fields<'a>(id: &'a str, issuer: &'a str, subject: &'a str) -> [&'a str; 3] {
    [id, issuer, subject]
}

pub(super) fn principal_status(p: &Principal) -> &'static str {
    if p.disabled_at.is_some() {
        "Disabled"
    } else {
        "Active"
    }
}

pub(crate) fn timestamp(epoch: i64) -> String {
    DateTime::from_timestamp(epoch, 0)
        .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_else(|| epoch.to_string())
}

pub(crate) fn token_timestamp(epoch: Option<i64>) -> Cow<'static, str> {
    epoch.map_or(Cow::Borrowed("Never"), |epoch| timestamp(epoch).into())
}

pub(crate) fn token_list<'a>(items: Option<&'a [String]>, separator: &str) -> Cow<'a, str> {
    items.map_or(Cow::Borrowed("All"), |items| items.join(separator).into())
}

pub(super) fn token_fields(token: &Token) -> [Cow<'_, str>; 6] {
    [
        token.id.as_str().into(),
        token.managed_name.as_deref().unwrap_or_default().into(),
        token_list(token.track_scope.as_deref(), ", "),
        token_list(token.subject_allowlist.as_deref(), ", "),
        token_list(Some(&token.scopes), " "),
        if token.is_managed() {
            "Managed"
        } else {
            "User-minted"
        }
        .into(),
    ]
}

pub(crate) fn token_state(token: &Token, now: i64) -> &'static str {
    if token.revoked_at.is_some() {
        "Revoked"
    } else if token.expires_at.is_some_and(|epoch| epoch <= now) {
        "Expired"
    } else {
        "Active"
    }
}

pub(super) const MIN_TOKEN_TIMESTAMP: i64 = DateTime::<Utc>::MIN_UTC.timestamp();
pub(super) const MAX_TOKEN_TIMESTAMP: i64 = DateTime::<Utc>::MAX_UTC.timestamp();
