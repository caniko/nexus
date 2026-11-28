use super::{Result, StoreError};
use chrono::{DateTime, SecondsFormat, Utc};
use nexus_core::{
    HIGHLIGHTS_SCHEMA_VERSION, HighlightKind, HighlightTrack, HighlightsSnapshot,
    PortfolioHighlights, RecentHighlight, TrackConfig, TrackHighlights, TrackKind,
    parse_allowlisted_moat_metrics_csv,
};
use std::{cmp::Reverse, collections::HashSet};

pub(super) fn selected_tracks(
    tracks: &[TrackConfig],
) -> (Option<&TrackConfig>, Option<&TrackConfig>) {
    let find = |id, audit| {
        tracks
            .iter()
            .find(|t| t.enabled && t.id == id && (t.kind == TrackKind::Audit) == audit)
    };
    (
        find("sorrel", false).or_else(|| find("reviews", false)),
        find("phemus", true).or_else(|| find("audits", true)),
    )
}

#[derive(sqlx::FromRow)]
pub(super) struct ReviewRow {
    pub id: String,
    pub dandiset_id: String,
    pub published_at: i64,
    pub name: Option<String>,
    pub mode: Option<String>,
    pub assets_opened: i64,
    pub assets_total: i64,
    pub published_findings: i64,
    pub human_verified_findings: i64,
}

#[derive(sqlx::FromRow)]
pub(super) struct AuditRow {
    pub id: String,
    pub title: String,
    pub published_at: i64,
    pub moat_sha: Option<String>,
}

#[derive(Default)]
pub(super) struct Projection {
    tracks: TrackHighlights,
    subjects: HashSet<(String, String)>,
    recent: Vec<(i64, RecentHighlight)>,
    moat: Option<(Reverse<i64>, String, String, String)>,
}

fn timestamp(epoch: i64) -> Result<String> {
    DateTime::from_timestamp(epoch, 0)
        .map(|at| at.to_rfc3339_opts(SecondsFormat::Secs, true))
        .ok_or_else(|| StoreError::Backend(anyhow::anyhow!("invalid publication timestamp")))
}

impl Projection {
    pub fn review(&mut self, track: &TrackConfig, origin: &str, r: ReviewRow) -> Result<()> {
        let s = &mut self.tracks.sorrel;
        s.published_count += 1;
        s.assets_opened += r.assets_opened as u64;
        s.assets_total += r.assets_total as u64;
        s.published_findings += r.published_findings as u64;
        s.human_verified_findings += r.human_verified_findings as u64;
        let title = r.name.filter(|name| !name.is_empty()).unwrap_or_else(|| {
            let label = if track.kind == TrackKind::Dandi {
                "Dandiset"
            } else {
                "Subject"
            };
            format!("{label} {}", r.dandiset_id)
        });
        self.subjects.insert((track.id.clone(), r.dandiset_id));
        let tags = std::iter::once(track.id.clone())
            .chain(r.mode.filter(|mode| !mode.is_empty()))
            .collect();
        self.recent.push((
            r.published_at,
            RecentHighlight {
                track: HighlightTrack::Sorrel,
                kind: HighlightKind::Review,
                url: format!("{origin}/{}/reviews/{}", track.id, r.id),
                id: r.id,
                title,
                published_at: timestamp(r.published_at)?,
                human_verified: r.human_verified_findings > 0,
                tags,
            },
        ));
        Ok(())
    }

    pub fn republished_feedback(&mut self, corrected: Option<i64>) {
        let s = &mut self.tracks.sorrel;
        s.republished_fixes += 1;
        s.units_corrected = s
            .units_corrected
            .saturating_add(corrected.and_then(|n| u64::try_from(n).ok()).unwrap_or(0));
    }

    pub fn audit(
        &mut self,
        track: &TrackConfig,
        origin: &str,
        a: AuditRow,
        metric_tables_verified: u64,
    ) -> Result<()> {
        let p = &mut self.tracks.phemus;
        p.published_count += 1;
        p.audit_bundles_published += 1;
        p.metric_tables_verified += metric_tables_verified;
        if let Some(sha) = a.moat_sha {
            let candidate = (Reverse(a.published_at), a.id.clone(), track.id.clone(), sha);
            if self
                .moat
                .as_ref()
                .is_none_or(|current| candidate < *current)
            {
                self.moat = Some(candidate);
            }
        }
        self.recent.push((
            a.published_at,
            RecentHighlight {
                track: HighlightTrack::Phemus,
                kind: HighlightKind::Audit,
                url: format!("{origin}/{}/bundles/{}", track.id, a.id),
                id: a.id,
                title: a.title,
                published_at: timestamp(a.published_at)?,
                human_verified: true,
                tags: vec![track.id.clone(), "audit".into()],
            },
        ));
        Ok(())
    }

    pub fn moat_sha(&self) -> Option<&str> {
        self.moat.as_ref().map(|(_, _, _, sha)| sha.as_str())
    }

    pub fn finish(mut self, moat_csv: Option<&[u8]>) -> HighlightsSnapshot {
        self.tracks.phemus.metrics = moat_csv
            .map(parse_allowlisted_moat_metrics_csv)
            .unwrap_or_default();
        let s = &mut self.tracks.sorrel;
        s.dandisets_reviewed = self.subjects.len() as u64;
        self.recent.sort_unstable_by(|(at, a), (bt, b)| {
            bt.cmp(at).then(a.id.cmp(&b.id)).then(a.url.cmp(&b.url))
        });
        HighlightsSnapshot {
            schema_version: HIGHLIGHTS_SCHEMA_VERSION,
            generated_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            portfolio: PortfolioHighlights {
                datasets_reviewed: s.dandisets_reviewed,
                assets_reviewed: s.assets_total,
                human_verified_findings: s.human_verified_findings,
                published_findings: s.published_findings,
                audit_bundles_published: self.tracks.phemus.audit_bundles_published,
            },
            tracks: self.tracks,
            recent: self.recent.into_iter().take(20).map(|(_, r)| r).collect(),
        }
    }
}
