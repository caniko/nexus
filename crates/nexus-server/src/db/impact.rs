use super::{Entry, items};
use serde_json::{Map, Value, json};
use std::collections::HashSet;

pub(super) fn score(entries: &[&Entry], feedback: &[&Value]) -> Value {
    let mut result = Map::new();
    let assets: Vec<_> = entries
        .iter()
        .flat_map(|r| items(&r.document["assets"]))
        .collect();
    let mut set = |key: &str, value| {
        result.insert(key.to_owned(), value);
    };
    set(
        "dandisets_reviewed",
        json!(
            entries
                .iter()
                .filter_map(|e| e.dandiset_id.as_ref())
                .collect::<HashSet<_>>()
                .len()
        ),
    );
    set("assets_reviewed", json!(assets.len()));
    for (key, status) in [("assets_ok", "ok"), ("assets_refused", "refused")] {
        set(
            key,
            json!(assets.iter().filter(|a| a["open_status"] == status).count()),
        );
    }
    let sum = |values: &[i64]| {
        if values.is_empty() {
            Value::Null
        } else {
            json!(values.iter().map(|&v| i128::from(v)).sum::<i128>())
        }
    };
    for (field, coverage) in [
        ("units_before", "n_assets_with_units"),
        ("good_before", ""),
        ("n_rp_contaminated", "n_assets_with_rp_post"),
        ("n_rp_screened", "n_assets_with_rp_screen"),
        ("n_isi_rate_flagged", "n_assets_with_isi_rate"),
        ("n_good_rp_contaminated", ""),
        ("n_good_rp_screened", ""),
        ("n_merges", ""),
        ("n_splits", ""),
        ("n_removed", ""),
        ("n_relabelled", ""),
    ] {
        let observed: Vec<_> = assets.iter().filter_map(|a| a[field].as_i64()).collect();
        set(field, sum(&observed));
        if !coverage.is_empty() {
            set(coverage, json!(observed.len()));
        }
    }
    for (suffix, field) in [
        ("rp_contaminated", "n_good_rp_contaminated"),
        ("rp_screened", "n_good_rp_screened"),
    ] {
        let covered: Vec<_> = assets
            .iter()
            .filter_map(|a| {
                Some((
                    a["good_before"].as_i64().filter(|n| *n > 0)?,
                    a[field].as_i64()?,
                ))
            })
            .collect();
        let denominator: Vec<_> = covered.iter().map(|(good, _)| *good).collect();
        let denominator_sum: i128 = denominator.iter().map(|&v| i128::from(v)).sum();
        let n: i128 = covered.iter().map(|(_, n)| i128::from(*n)).sum();
        set(
            &format!("n_assets_with_good_{suffix}"),
            json!(covered.len()),
        );
        set(&format!("good_before_with_{suffix}"), sum(&denominator));
        set(
            &format!("pct_good_{suffix}"),
            if denominator_sum == 0 {
                Value::Null
            } else {
                json!(100.0 * n as f64 / denominator_sum as f64)
            },
        );
    }
    let labels: Vec<_> = assets
        .iter()
        .filter_map(|a| {
            Some(a["units_before"].as_i64().filter(|n| *n > 0)? == a["unlabeled_before"].as_i64()?)
        })
        .collect();
    set(
        "pct_assets_unlabeled",
        if labels.is_empty() {
            Value::Null
        } else {
            json!(100.0 * labels.iter().filter(|&&v| v).count() as f64 / labels.len() as f64)
        },
    );
    set(
        "n_assets_with_curation",
        json!(
            assets
                .iter()
                .filter(|a| {
                    ["n_merges", "n_splits", "n_removed", "n_relabelled"]
                        .iter()
                        .any(|k| a[k].is_number())
                })
                .count()
        ),
    );
    let costs: Vec<_> = entries
        .iter()
        .filter_map(|e| {
            e.document["timing"]["cost_usd"].as_f64().or_else(|| {
                let observed: Vec<_> = items(&e.document["models"])
                    .iter()
                    .filter_map(|m| m["cost_usd"].as_f64())
                    .collect();
                (!observed.is_empty()).then(|| observed.iter().sum::<f64>())
            })
        })
        .collect();
    set(
        "total_cost_usd",
        if costs.is_empty() {
            Value::Null
        } else {
            json!(costs.iter().sum::<f64>())
        },
    );
    set("n_reviews_with_cost", json!(costs.len()));
    set(
        "n_feedback_sent",
        json!(
            feedback
                .iter()
                .filter(|f| f["first_notified_at"].is_string())
                .count()
        ),
    );
    let republished: Vec<_> = feedback
        .iter()
        .filter(|f| f["status"] == "republished")
        .collect();
    let corrected: Vec<_> = republished
        .iter()
        .filter_map(|f| f["units_corrected"].as_i64())
        .collect();
    set("n_feedback_republished", json!(republished.len()));
    set("units_corrected", sum(&corrected));
    set("n_feedback_with_units_corrected", json!(corrected.len()));
    Value::Object(result)
}
