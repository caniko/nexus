use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const HIGHLIGHTS_SCHEMA_VERSION: u32 = 1;
pub const ALLOWED_HIGHLIGHTS_ORIGINS: [&str; 4] = [
    "https://beloda.co",
    "https://sorrel.beloda.co",
    "https://phemus.beloda.co",
    "https://raven.beloda.co",
];
pub const PHEMUS_MOAT_METRIC_ALLOWLIST: [&str; 14] = [
    "bytecode_unique_hashes",
    "bytecode_total_program_rows",
    "bytecode_shared_hashes_ge2",
    "bytecode_programs_in_shared_hashes",
    "bytecode_shared_hashes_ge10",
    "bytecode_max_programs_per_hash",
    "open_shares_signer_with_facts",
    "upgrade_signers_total",
    "upgrade_signers_in_ge2_multisigs",
    "upgrade_signers_in_ge5_multisigs",
    "upgrade_signers_controlling_ge5_programs",
    "upgrade_signers_controlling_ge10_programs",
    "max_upgrade_multisigs_for_one_key",
    "max_upgrade_programs_for_one_key",
];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HighlightsSnapshot {
    pub schema_version: u32,
    pub generated_at: String,
    pub portfolio: PortfolioHighlights,
    pub tracks: TrackHighlights,
    pub recent: Vec<RecentHighlight>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortfolioHighlights {
    pub datasets_reviewed: u64,
    pub assets_reviewed: u64,
    pub human_verified_findings: u64,
    pub published_findings: u64,
    pub audit_bundles_published: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TrackHighlights {
    pub sorrel: SorrelHighlights,
    pub phemus: PhemusHighlights,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SorrelHighlights {
    pub published_count: u64,
    pub dandisets_reviewed: u64,
    pub assets_opened: u64,
    pub assets_total: u64,
    pub human_verified_findings: u64,
    pub published_findings: u64,
    pub units_corrected: u64,
    pub republished_fixes: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PhemusHighlights {
    pub published_count: u64,
    pub audit_bundles_published: u64,
    pub metric_tables_verified: u64,
    pub metrics: BTreeMap<String, f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HighlightTrack {
    Sorrel,
    Phemus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HighlightKind {
    Review,
    Audit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecentHighlight {
    pub track: HighlightTrack,
    pub kind: HighlightKind,
    pub id: String,
    pub title: String,
    pub published_at: String,
    pub human_verified: bool,
    pub tags: Vec<String>,
    pub url: String,
}

impl HighlightsSnapshot {
    pub fn to_json_bytes(&self) -> serde_json::Result<Vec<u8>> {
        serde_json::to_vec(self)
    }

    pub fn to_postcard_bytes(&self) -> postcard::Result<Vec<u8>> {
        postcard::to_stdvec(self)
    }

    pub fn from_postcard_bytes(bytes: &[u8]) -> postcard::Result<Self> {
        postcard::from_bytes(bytes)
    }
}

pub fn parse_allowlisted_moat_metrics_csv(csv_bytes: &[u8]) -> BTreeMap<String, f64> {
    let mut reader = csv::ReaderBuilder::new()
        .trim(csv::Trim::All)
        .has_headers(false)
        .flexible(true)
        .from_reader(csv_bytes);
    let mut rows = reader
        .records()
        .filter(|row| !matches!(row, Ok(r) if r.len() == 1 && r[0].is_empty()));
    if !matches!(rows.next(), Some(Ok(h)) if h.len() == 2 && &h[0] == "metric" && matches!(&h[1], "val" | "value"))
    {
        return BTreeMap::new();
    }
    rows.filter_map(|row| {
        let row = row.ok()?;
        if row.len() != 2 {
            return None;
        }
        let key = &row[0];
        if !PHEMUS_MOAT_METRIC_ALLOWLIST.contains(&key) {
            return None;
        }
        let value: f64 = row[1].parse().ok()?;
        value.is_finite().then(|| (key.to_owned(), value))
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v1_schema_and_codec_roundtrip() {
        let wire = serde_json::json!({
            "schema_version": 1,
            "generated_at": "2026-01-01T00:00:00Z",
            "portfolio": {
                "datasets_reviewed": 1, "assets_reviewed": 2, "human_verified_findings": 0,
                "published_findings": 1, "audit_bundles_published": 1
            },
            "tracks": {
                "sorrel": {
                    "published_count": 1, "dandisets_reviewed": 1, "assets_opened": 1,
                    "assets_total": 2, "human_verified_findings": 0, "published_findings": 1,
                    "units_corrected": 45, "republished_fixes": 1
                },
                "phemus": {
                    "published_count": 1, "audit_bundles_published": 1,
                    "metric_tables_verified": 1, "metrics": {"bytecode_unique_hashes": 42.0}
                }
            },
            "recent": [{
                "track": "sorrel", "kind": "review", "id": "abc", "title": "Public title",
                "published_at": "2026-01-01T00:00:00Z", "human_verified": false, "tags": [],
                "url": "https://nexus.beloda.co/sorrel/reviews/abc"
            }]
        });
        let snapshot: HighlightsSnapshot = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&snapshot.to_json_bytes().unwrap())
                .unwrap(),
            wire
        );
        assert_eq!(
            HighlightsSnapshot::from_postcard_bytes(&snapshot.to_postcard_bytes().unwrap())
                .unwrap(),
            snapshot
        );
    }

    #[test]
    fn only_finite_allowlisted_values_from_exact_schema() {
        let csv = b"\n \t\n metric , value \n\nbytecode_unique_hashes, 42 \n\
            bytecode_cluster_size_2,2\nsecret_key,1\nupgrade_signers_total,NaN\n\
            max_upgrade_programs_for_one_key,inf\nbytecode_total_program_rows,5,extra\n\
            open_shares_signer_with_facts,3\n";
        assert_eq!(
            parse_allowlisted_moat_metrics_csv(csv),
            BTreeMap::from([
                ("bytecode_unique_hashes".into(), 42.0),
                ("open_shares_signer_with_facts".into(), 3.0),
            ])
        );
        assert!(
            parse_allowlisted_moat_metrics_csv(b"metric,val,other\nupgrade_signers_total,1,2")
                .is_empty()
        );
        assert_eq!(
            parse_allowlisted_moat_metrics_csv(b"metric,val\nupgrade_signers_total,1")["upgrade_signers_total"],
            1.0
        );
    }
}
