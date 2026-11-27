#[cfg(feature = "brick-dandi")]
use crate::bundle::ReviewDocument;
use crate::{
    Error,
    bundle::{pg_text, require, schema},
    epoch,
    json::{MAX_MANIFEST_BYTES, canonical_json_bytes_limit},
};
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedbackStatus {
    Drafted,
    Sent,
    Reminded,
    Acknowledged,
    Accepted,
    Republished,
    Declined,
    NoResponsePublished,
}

impl FeedbackStatus {
    fn response(self) -> bool {
        matches!(self, Self::Acknowledged | Self::Accepted)
    }
    fn published(self) -> bool {
        matches!(self, Self::Republished | Self::NoResponsePublished)
    }
    fn terminal(self) -> bool {
        self.published() || self == Self::Declined
    }
    fn rank(self) -> Option<u8> {
        match self {
            Self::Drafted => Some(0),
            Self::Sent => Some(1),
            Self::Reminded => Some(2),
            Self::Acknowledged => Some(3),
            Self::Accepted => Some(4),
            _ => None,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Hash, Deserialize)]
pub struct QuotedFinding {
    pub review_id: String,
    pub finding_id: String,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct Subject {
    pub review_ids: Vec<String>,
    pub quoted_finding_ids: Vec<QuotedFinding>,
}

#[derive(Debug, Deserialize)]
pub struct FeedbackEvent {
    pub at: String,
    pub status: FeedbackStatus,
    pub actor: String,
    pub subject: Option<Subject>,
    pub recipient: Option<String>,
    pub channel: Option<String>,
    #[serde(default)]
    pub early_followup: bool,
}

#[derive(Debug, Deserialize)]
pub struct FeedbackRecord {
    pub feedback_id: String,
    #[serde(alias = "dandiset_id")]
    pub subject_id: String,
    #[serde(flatten)]
    pub subject: Subject,
    pub channel: String,
    pub recipient: Option<String>,
    pub status: FeedbackStatus,
    pub events: Vec<FeedbackEvent>,
    pub disclosure_days: Option<i64>,
    pub reminder_after_days: Option<i64>,
    pub first_notified_at: Option<String>,
    pub reminder_sent_at: Option<String>,
    pub publish_eligible_at: Option<String>,
    pub extension_until: Option<String>,
    pub extension_reason: Option<String>,
    pub published_at: Option<String>,
    pub units_corrected: Option<i64>,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Timers {
    pub first: Option<i64>,
    pub due: Option<i64>,
    pub eligible: Option<i64>,
    pub extension: Option<i64>,
}

impl FeedbackRecord {
    pub fn validate(doc: &Value, now: i64) -> Result<(Self, Timers), Error> {
        use FeedbackStatus::*;
        canonical_json_bytes_limit(doc, MAX_MANIFEST_BYTES)?;
        schema(doc, "feedback")?;
        pg_text(doc)?;
        let record: Self = serde_json::from_value(doc.clone())?;
        let mut ids = HashSet::new();
        let mut quotes = HashSet::new();
        require(
            record.subject.review_ids.iter().all(|id| ids.insert(id))
                && record
                    .subject
                    .quoted_finding_ids
                    .iter()
                    .all(|q| quotes.insert(q) && ids.contains(&q.review_id)),
            "duplicate or unrelated feedback reference",
        )?;

        let dates: Vec<_> = record
            .events
            .iter()
            .map(|e| epoch(&e.at))
            .collect::<Result<_, _>>()?;
        require(
            dates.windows(2).all(|w| w[0] <= w[1])
                && dates.last().is_some_and(|&d| d <= now)
                && record
                    .events
                    .last()
                    .is_some_and(|e| e.status == record.status),
            "feedback event order or status invalid",
        )?;
        let first = |predicate: fn(&FeedbackEvent) -> bool| {
            record
                .events
                .iter()
                .zip(&dates)
                .find_map(|(e, &t)| predicate(e).then_some(t))
        };
        let sent = first(|e| e.status == Sent && !e.early_followup);
        let reminder = first(|e| e.status == Reminded);
        let published = first(|e| e.status.published());
        let schedule = |days: i64| {
            sent.map(|at| {
                days.checked_mul(86400)
                    .and_then(|seconds| at.checked_add(seconds))
                    .ok_or(Error::Invalid("disclosure timer exceeds INT64"))
            })
            .transpose()
        };
        let eligible = schedule(record.disclosure_days.unwrap_or(30))?;
        let due = schedule(record.reminder_after_days.unwrap_or(14))?;
        for (stamp, expected) in [
            (&record.first_notified_at, sent),
            (&record.reminder_sent_at, reminder),
            (&record.publish_eligible_at, eligible),
            (&record.published_at, published),
        ] {
            require(
                stamp.as_deref().map(epoch).transpose()? == expected,
                "feedback timestamp disagrees with event history",
            )?;
        }
        let extension = record.extension_until.as_deref().map(epoch).transpose()?;
        if extension.is_some() {
            require(
                record.status.response()
                    && record
                        .extension_reason
                        .as_deref()
                        .is_some_and(|s| !s.trim().is_empty()),
                "extension requires an active response and a reason",
            )?;
        }
        let mut previous = Drafted;
        for (event, at) in record.events.iter().zip(dates) {
            let status = event.status;
            require(
                if previous.terminal() {
                    previous == status
                } else {
                    status
                        .rank()
                        .is_none_or(|rank| previous.rank().is_some_and(|prev| rank >= prev))
                },
                "invalid feedback state transition",
            )?;
            if matches!(status, Sent | Reminded)
                || (status != Drafted && previous == Drafted)
                || event.subject.is_some()
            {
                require(
                    event.subject.as_ref() == Some(&record.subject),
                    "feedback subject differs from frozen event",
                )?;
            }
            if matches!(status, Sent | Reminded) {
                require(
                    event.recipient == record.recipient
                        && event.channel.as_ref() == Some(&record.channel),
                    "feedback destination differs from frozen event",
                )?;
            }
            if event.early_followup {
                require(
                    previous == Sent && due.is_some_and(|due| at < due),
                    "early follow-up requires a prior send before reminder due",
                )?;
            }
            if status == Reminded {
                require(due.is_some_and(|due| at >= due), "reminder is not due")?;
            }
            if status == NoResponsePublished {
                require(
                    eligible.is_some_and(|eligible| at >= eligible) && !previous.response(),
                    "grace period or response prevents disclosure",
                )?;
            }
            previous = status;
        }
        Ok((
            record,
            Timers {
                first: sent,
                due,
                eligible,
                extension,
            },
        ))
    }

    #[cfg(feature = "brick-dandi")]
    pub fn check_reviews(
        &self,
        lookup: impl Fn(&str) -> Option<ReviewDocument>,
    ) -> Result<(), Error> {
        for id in &self.subject.review_ids {
            let review = lookup(id).ok_or(Error::Invalid("feedback references unknown review"))?;
            self.check_review(id, &review)?;
        }
        Ok(())
    }

    #[cfg(feature = "brick-dandi")]
    pub fn check_review(&self, id: &str, review: &ReviewDocument) -> Result<(), Error> {
        if review.dandiset.id != self.subject_id {
            return Err(Error::Conflict);
        }
        for quote in self
            .subject
            .quoted_finding_ids
            .iter()
            .filter(|q| q.review_id == id)
        {
            require(
                review.findings.iter().any(|f| {
                    f.id == quote.finding_id
                        && (self.status == FeedbackStatus::Drafted || f.human_verified)
                }),
                "quoted finding missing or not human-verified",
            )?;
        }
        Ok(())
    }

    pub fn check_update(old: &Value, new: &Value) -> Result<(), Error> {
        let old_events = old["events"].as_array().ok_or(Error::Conflict)?;
        let new_events = new["events"].as_array().ok_or(Error::Conflict)?;
        fn subject_id(doc: &Value) -> Option<&str> {
            match (doc.get("subject_id"), doc.get("dandiset_id")) {
                (Some(id), None) | (None, Some(id)) => id.as_str(),
                _ => None,
            }
        }
        require(
            subject_id(old).is_some_and(|id| Some(id) == subject_id(new))
                && new_events.starts_with(old_events),
            "event history is append-only",
        )?;
        let terminal = |value: &Value| {
            matches!(
                value.as_str(),
                Some("republished" | "declined" | "no_response_published")
            )
        };
        let appended = new_events.get(old_events.len()..).unwrap_or_default();
        let resolved = !terminal(&old["status"]) && appended.iter().any(|e| terminal(&e["status"]));
        for key in ["publish_eligible_at", "extension_until"] {
            let old_deadline = old[key].as_str().map(epoch).transpose()?;
            let new_deadline = new[key].as_str().map(epoch).transpose()?;
            if !resolved && old_deadline.is_some() && new_deadline < old_deadline {
                return Err(Error::Conflict);
            }
        }
        if !resolved
            && old["extension_until"] != new["extension_until"]
            && !appended
                .iter()
                .any(|e| matches!(e["status"].as_str(), Some("acknowledged" | "accepted")))
        {
            return Err(Error::Conflict);
        }
        if old["status"] != "drafted" {
            for key in ["review_ids", "quoted_finding_ids", "recipient", "channel"] {
                require(
                    old[key] == new[key],
                    "notified subject and destination are immutable",
                )?;
            }
            for (key, default) in [("disclosure_days", 30), ("reminder_after_days", 14)] {
                require(
                    old[key].as_i64().unwrap_or(default) == new[key].as_i64().unwrap_or(default),
                    "disclosure policy is immutable after notification",
                )?;
            }
        }
        Ok(())
    }

    pub fn bucket(&self, timer: Timers, now: i64) -> &'static str {
        use FeedbackStatus::*;
        match self.status {
            Republished | NoResponsePublished => "published",
            Acknowledged | Accepted if timer.extension.is_some_and(|t| now < t) => "extended",
            Acknowledged | Accepted | Declined => "resolved",
            Sent | Reminded if timer.eligible.is_some_and(|t| now >= t) => {
                "publish_eligible_ghosted"
            }
            Sent if timer.due.is_some_and(|t| now >= t) => "reminder_due",
            _ => "in_grace_period",
        }
    }
}

pub fn timestamp(epoch: i64) -> String {
    chrono::DateTime::from_timestamp(epoch, 0)
        .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_else(|| i64::to_string(&epoch))
}
