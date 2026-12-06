use chrono::{DateTime, Datelike, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const BATCH_LIMIT: usize = 256;
pub(crate) const LIVE_EVENT_CAPACITY: usize = 1024;
pub(crate) const LIVE_JSON_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields)]
pub struct ValueKey {
    pub track: String,
    pub key: String,
}

fn object() -> Value {
    serde_json::json!({})
}

fn yes() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize, Serialize, sqlx::FromRow, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ValueInput {
    pub key: String,
    #[sqlx(rename = "value_json")]
    pub value: Value,
    pub value_type: String,
    pub unit: Option<String>,
    pub label: Option<String>,
    pub as_of: DateTime<Utc>,
    pub revision: String,
    pub source_url: Option<String>,
    pub ttl_secs: Option<i32>,
    #[serde(default = "object")]
    #[sqlx(rename = "provenance_json")]
    pub provenance: Value,
    #[serde(default = "yes")]
    pub is_public: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, sqlx::FromRow)]
#[serde(deny_unknown_fields)]
pub struct LiveValue {
    #[serde(rename = "track")]
    #[sqlx(rename = "track_id")]
    pub track: String,
    pub source_origin: String,
    pub observed_at: DateTime<Utc>,
    pub hop_count: i32,
    #[serde(flatten)]
    #[sqlx(flatten)]
    pub data: ValueInput,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ValueAction {
    Skip,
    RefreshObservation,
    Store,
}

pub(crate) fn truncate_micros(dt: DateTime<Utc>) -> DateTime<Utc> {
    DateTime::from_timestamp_micros(dt.timestamp_micros()).unwrap_or(dt)
}

impl LiveValue {
    pub(crate) fn normalize_timestamps(&mut self) {
        self.data.as_of = truncate_micros(self.data.as_of);
        self.observed_at = truncate_micros(self.observed_at);
    }

    pub(crate) fn advance_local_observation(&mut self, previous: DateTime<Utc>) {
        if self.hop_count == 0 && self.observed_at <= previous {
            self.observed_at = previous + chrono::TimeDelta::microseconds(1);
        }
    }

    pub fn dto(&self, now: DateTime<Utc>) -> Value {
        let mut dto = serde_json::json!(self);
        let fields = dto
            .as_object_mut()
            .expect("live value serializes as an object");
        fields.remove("is_public");
        fields.remove("hop_count");
        fields.insert(
            "stale".into(),
            Value::Bool(self.data.ttl_secs.is_some_and(|ttl| {
                now.signed_duration_since(self.data.as_of) >= chrono::Duration::seconds(ttl.into())
            })),
        );
        dto
    }

    pub(crate) fn classify_update(&self, old: &Self) -> ValueAction {
        self.classify_update_with_json(
            old,
            self.data.value == old.data.value && self.data.provenance == old.data.provenance,
        )
    }

    pub(crate) fn classify_update_with_json(&self, old: &Self, same_json: bool) -> ValueAction {
        if self.hop_count > 0
            && (
                self.observed_at.timestamp_micros(),
                self.data.as_of.timestamp_micros(),
            ) < (
                old.observed_at.timestamp_micros(),
                old.data.as_of.timestamp_micros(),
            )
        {
            return ValueAction::Skip;
        }
        let (new, old_data) = (&self.data, &old.data);
        let same_content = new.revision == old_data.revision
            && same_json
            && new.value_type == old_data.value_type
            && new.label == old_data.label
            && new.unit == old_data.unit
            && new.source_url == old_data.source_url
            && new.ttl_secs == old_data.ttl_secs
            && new.is_public == old_data.is_public;
        if same_content {
            if new.as_of > old_data.as_of
                || (self.hop_count > 0 && self.observed_at > old.observed_at)
            {
                ValueAction::RefreshObservation
            } else {
                ValueAction::Skip
            }
        } else {
            ValueAction::Store
        }
    }
}

#[derive(Clone, Debug, Serialize, sqlx::FromRow)]
pub struct ValueHistory {
    pub revision: String,
    #[sqlx(rename = "value_json")]
    pub value: Value,
    pub as_of: DateTime<Utc>,
    pub observed_at: DateTime<Utc>,
}

impl From<&LiveValue> for ValueHistory {
    fn from(value: &LiveValue) -> Self {
        Self {
            revision: value.data.revision.clone(),
            value: value.data.value.clone(),
            as_of: value.data.as_of,
            observed_at: value.observed_at,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, sqlx::FromRow)]
#[serde(deny_unknown_fields)]
pub struct DevelopmentInput {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub summary: String,
    pub canonical_url: String,
    pub occurred_at: DateTime<Utc>,
    #[serde(default)]
    #[sqlx(json)]
    pub tags: Vec<String>,
    #[serde(default = "object")]
    #[sqlx(rename = "payload_json")]
    pub payload: Value,
    #[serde(default = "yes")]
    pub is_public: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, sqlx::FromRow)]
#[serde(deny_unknown_fields)]
pub struct Development {
    pub seq: i64,
    #[sqlx(rename = "track_id")]
    pub track: String,
    pub source_origin: String,
    pub hop_count: i32,
    #[serde(flatten)]
    #[sqlx(flatten)]
    pub data: DevelopmentInput,
}

impl Development {
    pub fn dto(&self) -> Value {
        let mut dto = serde_json::json!(self);
        dto.as_object_mut()
            .expect("development serializes as an object")
            .remove("is_public");
        dto
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Ingest {
    pub source_origin: String,
    pub target_track: String,
    #[serde(default)]
    pub values: Vec<LiveValue>,
    #[serde(default)]
    pub developments: Vec<Development>,
}

#[derive(Default, Debug, Deserialize, Serialize)]
pub struct IngestReceipt {
    pub accepted_values: usize,
    pub unchanged_values: usize,
    pub accepted_developments: usize,
    pub duplicate_developments: usize,
    pub highest_remote_seq: i64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum LiveEvent {
    Development,
    Value { track: String, key: String },
    Reset,
}

#[derive(Default, Clone, Debug, sqlx::FromRow)]
pub struct ShipState {
    pub target_id: String,
    pub last_acked_seq: i64,
    pub last_values_digest: Option<String>,
    pub last_shipped_at: Option<DateTime<Utc>>,
    pub consecutive_failures: i32,
    pub next_attempt_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    pub(crate) state_version: i64,
}

pub(crate) const VALUE_LABEL_BYTES: usize = 256;

pub(crate) fn valid_value(value: &ValueInput) -> bool {
    nexus_core::config::valid_key(&value.key)
        && text(&value.revision, 256)
        && text(&value.value_type, 64)
        && value.unit.as_deref().is_none_or(|s| text(s, 128))
        && value
            .label
            .as_deref()
            .is_none_or(|s| text(s, VALUE_LABEL_BYTES))
        && value.ttl_secs.is_none_or(|ttl| ttl >= 0)
        && (1..=9999).contains(&value.as_of.year())
        && value.source_url.as_deref().is_none_or(valid_url)
        && value_json_within_budget(&value.value, &value.provenance)
}

pub(crate) fn valid_development(development: &DevelopmentInput) -> bool {
    text(&development.id, 256)
        && nexus_core::config::valid_key(&development.kind)
        && text(&development.title, 512)
        && development.summary.len() <= 8192
        && !development.summary.contains('\0')
        && valid_url(&development.canonical_url)
        && rss_date_supported(development.occurred_at)
        && development.tags.len() <= 64
        && development.tags.iter().all(|tag| text(tag, 128))
        && safe_json(&development.payload)
}

pub(crate) fn rss_date_supported(date: DateTime<Utc>) -> bool {
    (1..=9999).contains(&date.year())
}

pub(crate) fn origin(raw: &str) -> Option<String> {
    let url = nexus_core::endpoint(raw, true).ok()?;
    (url.path() == "/" && url.query().is_none()).then(|| url.origin().ascii_serialization())
}

fn valid_url(url: &str) -> bool {
    text(url, 2048) && nexus_core::endpoint(url, true).is_ok()
}

fn text(value: &str, max: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max && !value.contains('\0')
}

pub(crate) fn safe_json(value: &Value) -> bool {
    normalized_json_bytes(value).is_some()
}

pub(crate) fn value_json_within_budget(value: &Value, provenance: &Value) -> bool {
    normalized_json_bytes(value)
        .zip(normalized_json_bytes(provenance))
        .is_some_and(|(value, provenance)| value + provenance <= LIVE_JSON_BYTES)
}

pub(crate) fn normalized_json_bytes(value: &Value) -> Option<usize> {
    fn spend(remaining: &mut usize, bytes: usize) -> bool {
        let Some(left) = remaining.checked_sub(bytes) else {
            return false;
        };
        *remaining = left;
        true
    }

    fn string(s: &str, remaining: &mut usize) -> bool {
        spend(remaining, s.len() + 2)
            && s.bytes().all(|b| match b {
                0 => false,
                b'"' | b'\\' | 8 | 9 | 10 | 12 | 13 => spend(remaining, 1),
                1..=31 => spend(remaining, 5),
                _ => true,
            })
    }

    // Include JSONB's separator spaces and an upper bound on decimal expansion.
    fn fits(value: &Value, remaining: &mut usize) -> bool {
        match value {
            Value::Null => spend(remaining, 4),
            Value::Bool(v) => spend(remaining, if *v { 4 } else { 5 }),
            Value::String(s) => string(s, remaining),
            Value::Array(values) => {
                spend(remaining, 2 + 2 * values.len().saturating_sub(1))
                    && values.iter().all(|v| fits(v, remaining))
            }
            Value::Object(fields) => {
                spend(remaining, 2 + 2 * fields.len().saturating_sub(1))
                    && fields.iter().all(|(k, v)| {
                        k != "$serde_json::private::Number"
                            && string(k, remaining)
                            && spend(remaining, 2)
                            && fits(v, remaining)
                    })
            }
            Value::Number(number) => {
                let raw = number.as_str();
                let exponent = raw.split_once(['e', 'E']).map_or(Some(0), |(_, suffix)| {
                    suffix.parse::<i32>().ok().map(i32::unsigned_abs)
                });
                exponent.is_some_and(|e| {
                    let cost = raw.len().saturating_add(e as usize);
                    cost <= 1024 && spend(remaining, cost)
                })
            }
        }
    }
    let mut remaining = LIVE_JSON_BYTES;
    fits(value, &mut remaining).then_some(LIVE_JSON_BYTES - remaining)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeDelta;
    use serde_json::json;

    #[test]
    fn value_budget_includes_provenance() {
        let value = Value::String("x".repeat(LIVE_JSON_BYTES - 4));
        assert!(value_json_within_budget(&value, &json!({})));
        assert!(!value_json_within_budget(
            &value,
            &json!({"origin": "catalog"})
        ));
    }

    #[test]
    fn ttl_is_measured_from_as_of_and_exact_retries_preserve_observation() {
        let as_of = DateTime::UNIX_EPOCH;
        let mut value: LiveValue = serde_json::from_value(json!({
            "track": "live", "source_origin": "https://nexus.example", "hop_count": 0,
            "key": "count", "value": 20, "value_type": "number", "revision": "r1",
            "as_of": as_of, "observed_at": as_of + TimeDelta::seconds(5), "ttl_secs": 60,
        }))
        .unwrap();
        assert_eq!(value.dto(as_of + TimeDelta::seconds(59))["stale"], false);
        assert_eq!(value.dto(as_of + TimeDelta::seconds(60))["stale"], true);
        let old = value.clone();
        value.observed_at += TimeDelta::seconds(30);
        assert_eq!(value.classify_update(&old), ValueAction::Skip);
        value.data.as_of += TimeDelta::seconds(30);
        assert_eq!(value.classify_update(&old), ValueAction::RefreshObservation);
        value.data.is_public = false;
        assert_eq!(value.classify_update(&old), ValueAction::Store);
        value.data.ttl_secs = None;
        assert_eq!(value.dto(as_of + TimeDelta::days(1))["stale"], false);

        // Pre-2000 nanosecond timestamps normalize to exact microseconds so storage
        // and comparison agree regardless of SQLx epoch truncation direction.
        let mut pre2000 = old;
        pre2000.data.as_of = "1999-12-31T23:59:59.123457000Z".parse().unwrap();
        pre2000.normalize_timestamps();
        let mut retry = pre2000.clone();
        retry.data.as_of = "1999-12-31T23:59:59.123457100Z".parse().unwrap();
        retry.normalize_timestamps();
        assert_eq!(pre2000.data.as_of, retry.data.as_of);
        assert_eq!(retry.classify_update(&pre2000), ValueAction::Skip);
    }
}
