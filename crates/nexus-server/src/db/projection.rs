#[cfg(feature = "brick-audit")]
use super::{Entry, Result, items};
use crate::live::{Development, DevelopmentInput, LiveValue, ValueInput};
use chrono::{DateTime, Utc};
use nexus_core::{TrackConfig, TrackKind, sha256};
use serde_json::{Value, json};

pub(super) fn prefix(kind: TrackKind) -> Option<&'static str> {
    match kind {
        TrackKind::Audit => Some("audit."),
        TrackKind::Dandi | TrackKind::SubjectReview => Some("impact."),
        TrackKind::LiveFeed => None,
    }
}

pub(super) struct Projection<'a> {
    pub track: &'a TrackConfig,
    pub origin: &'a str,
    now: DateTime<Utc>,
    pub values: Vec<LiveValue>,
}

impl<'a> Projection<'a> {
    pub fn new(track: &'a TrackConfig, origin: &'a str) -> Self {
        Self {
            track,
            origin,
            now: Utc::now(),
            values: vec![],
        }
    }

    fn value(&mut self, data: ValueInput) {
        self.values.push(LiveValue {
            track: self.track.id.clone(),
            source_origin: self.origin.into(),
            observed_at: self.now,
            hop_count: 0,
            data,
        });
    }

    pub fn impact(&mut self, score: Value) {
        for (key, value) in score.as_object().into_iter().flatten() {
            if !value.is_number() && !value.is_null() {
                continue;
            }
            self.value(ValueInput {
                key: format!("impact.{key}"),
                value: value.clone(),
                value_type: "number".into(),
                label: Some(key.replace('_', " ")),
                unit: None,
                as_of: self.now,
                revision: sha256(value.to_string().as_bytes()),
                source_url: Some(format!(
                    "{}/{}/data/impact.json",
                    self.origin, self.track.id
                )),
                ttl_secs: None,
                provenance: json!({"projection": "published_review_impact"}),
                is_public: true,
            });
        }
    }

    #[cfg(feature = "brick-audit")]
    pub fn audit(&mut self, name: &str, entry: &Entry, sha: &str, bytes: &[u8]) -> Result<()> {
        use nexus_core::bundle::MetricTable;
        let value = match MetricTable::parse(name, bytes)? {
            MetricTable::Csv { headers, rows } => json!({"headers": headers, "rows": rows}),
            MetricTable::Json(value) => value,
        };
        let provenance =
            json!({"projection": "published_audit_metric", "bundle_id": entry.id, "path": name});
        if !crate::live::value_json_within_budget(&value, &provenance) {
            return Err(nexus_core::Error::Invalid(
                "metric table contains unsupported JSON or exceeds the normalized JSON limit",
            )
            .into());
        }
        let key = audit_key(name);
        let key = if self
            .track
            .metric_tables
            .iter()
            .filter(|name| audit_key(name) == key)
            .count()
            > 1
        {
            format!(
                "{}.{}",
                &key[..key.len().min(111)],
                &sha256(name.as_bytes())[..16]
            )
        } else {
            key
        };
        let as_of = entry
            .published_at
            .and_then(|ts| DateTime::from_timestamp(ts, 0))
            .unwrap_or(self.now);
        self.value(ValueInput {
            key,
            value,
            value_type: "table".into(),
            unit: None,
            label: Some(name[..name.floor_char_boundary(crate::live::VALUE_LABEL_BYTES)].into()),
            as_of,
            revision: sha.into(),
            source_url: Some(format!("{}/{}/artifacts/{sha}", self.origin, self.track.id)),
            ttl_secs: None,
            provenance,
            is_public: true,
        });
        Ok(())
    }

    pub fn development(&self) -> Development {
        let impact = self.track.kind != TrackKind::Audit;
        Development {
            seq: 0,
            track: self.track.id.clone(),
            source_origin: self.origin.into(),
            hop_count: 0,
            data: DevelopmentInput {
                id: format!("projection:{}:{}", self.track.id, self.now.to_rfc3339()),
                kind: "publication_projection".into(),
                title: if impact {
                    "Published review impact updated"
                } else {
                    "Published audit metrics updated"
                }
                .into(),
                summary: String::new(),
                canonical_url: format!(
                    "{}/{}{}",
                    self.origin,
                    self.track.id,
                    if impact { "/data/impact.json" } else { "" }
                ),
                occurred_at: self.now,
                tags: vec![],
                payload: json!({}),
                is_public: true,
            },
        }
    }
}

pub(super) fn same_value(kind: TrackKind, value: &mut LiveValue, old: &LiveValue) -> bool {
    same_value_with_json(
        kind,
        value,
        old,
        value.data.value == old.data.value && value.data.provenance == old.data.provenance,
    )
}

pub(super) fn same_value_with_json(
    kind: TrackKind,
    value: &mut LiveValue,
    old: &LiveValue,
    same_json: bool,
) -> bool {
    if kind != TrackKind::Audit && old.data.revision == value.data.revision {
        value.data.as_of = old.data.as_of;
    }
    value.source_origin == old.source_origin
        && value.classify_update_with_json(old, same_json) == crate::live::ValueAction::Skip
}

#[cfg(feature = "brick-audit")]
pub(super) fn latest_table<'a>(
    entries: impl Iterator<Item = &'a Entry>,
    name: &str,
) -> Option<(&'a Entry, &'a str)> {
    entries
        .filter_map(|entry| {
            entry.published_at?;
            let sha = items(&entry.document["files"])
                .iter()
                .find(|f| f["path"] == name)?["sha256"]
                .as_str()?;
            Some((entry, sha))
        })
        .max_by_key(|(entry, _)| (entry.published_at, &entry.id))
}

#[cfg(feature = "brick-audit")]
fn audit_key(name: &str) -> String {
    let mut key = String::from("audit.");
    key.extend(name.bytes().map(|b| match b.to_ascii_lowercase() {
        b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-' => char::from(b.to_ascii_lowercase()),
        b'/' => '.',
        _ => '_',
    }));
    if key.len() > 128 {
        key.truncate(111);
        key.push('.');
        key.push_str(&sha256(name.as_bytes())[..16]);
    }
    key
}
