use nexus_core::{canonical_json_bytes, parse_json, sha256};

#[test]
fn phase_one_python_json_vector() {
    let value =
        parse_json(br#"{"z":9223372036854775807,"a":[1.0,-0.0,0.00001,1e-4,1e16,"caf\u00e9"]}"#)
            .unwrap();
    assert_eq!(
        sha256(&canonical_json_bytes(&value).unwrap()),
        "d54fcc0fc6db3531f74cc5a5b64d6490afb9212baa925de3542672a19a2a9763"
    );
    assert!(parse_json(br#"{"outer":{"k":1,"k":2}}"#).is_err());
    assert!(canonical_json_bytes(&parse_json(b"1e400").unwrap()).is_err());
}

#[test]
fn config_validates_track_slugs_and_audit_paths() {
    use nexus_core::{NexusConfig, TrackKind};

    let input = r#"
[site]
token_prefix = "research_"

[[tracks]]
id = "quality-audit"
kind = "audit"
title = "Quality audit"
short_title = "Audit"
description = "Checks the evidence."
project_url = "https://example.org/audit"
required_files = ["evidence/notes.md"]
metric_tables = ["tables/checks.csv"]
"#;
    let config = NexusConfig::from_toml_str(input).unwrap();
    assert_eq!(config.site.token_prefix, "research_");
    assert_eq!(config.tracks[0].kind, TrackKind::Audit);
    assert_eq!(NexusConfig::default().site.token_prefix, "nxs_");
    for (old, invalid) in [
        ("research_", ""),
        ("research_", "non-ascii-é"),
        ("quality-audit", "-quality"),
        ("evidence/notes.md", "../notes.md"),
        ("evidence/notes.md", "evidence/file:name"),
        ("tables/checks.csv", "tables/checks.txt"),
    ] {
        assert!(NexusConfig::from_toml_str(&input.replace(old, invalid)).is_err());
    }
    let track = input.split_once("[[tracks]]").unwrap().1;
    assert!(NexusConfig::from_toml_str(&format!("{input}\n[[tracks]]{track}")).is_err());
}

#[cfg(feature = "brick-audit")]
#[test]
fn audit_validates_track_files_and_parses_metrics_after_hash_verification() {
    use nexus_core::{AuditBundle, AuditTrackSpec, Error, Upload, bundle::MetricTable};
    use serde_json::json;
    use std::collections::BTreeMap;

    let spec = AuditTrackSpec {
        required_files: vec!["evidence/notes.md".into()],
        metric_tables: vec!["results.csv".into(), "results.json".into()],
        ..AuditTrackSpec::default()
    };
    let files = BTreeMap::from([
        ("evidence/notes.md".into(), b"# Notes".to_vec()),
        ("report.md".into(), b"# Audit".to_vec()),
        (
            "results.csv".into(),
            b"check,result\n\"A,B\",pass\n".to_vec(),
        ),
        ("results.json".into(), br#"[{"total":1}]"#.to_vec()),
    ]);
    let make_upload = |files: BTreeMap<String, Vec<u8>>| {
        let entries: Vec<_> = files
            .iter()
            .map(|(path, bytes)| {
                let kind = match path.as_str() {
                    "report.md" => "report_md",
                    "results.csv" => "metrics_csv",
                    "results.json" => "metrics_json",
                    _ => "notes",
                };
                json!({"path": path, "kind": kind, "sha256": sha256(bytes), "size_bytes": bytes.len()})
            })
            .collect();
        let doc = json!({"schema_version":"1", "title":"Audit", "created_at":"2026-01-01T00:00:00Z", "files": entries});
        (
            sha256(&canonical_json_bytes(&doc).unwrap()),
            Upload { doc, files },
        )
    };
    let (id, upload) = make_upload(files.clone());
    let bundle = AuditBundle::validate_for_track(&spec, &id, upload.clone()).unwrap();
    assert_eq!(bundle.id, id);
    assert!(
        matches!(&bundle.metrics["results.csv"], MetricTable::Csv { headers, rows }
        if headers == &["check", "result"] && rows == &[vec!["A,B", "pass"]])
    );
    assert!(
        matches!(&bundle.metrics["results.json"], MetricTable::Json(value)
        if value == &json!([{"total":1}]))
    );

    let mut tampered = upload;
    tampered.files.get_mut("results.csv").unwrap()[0] = b'X';
    assert!(matches!(
        AuditBundle::validate_for_track(&spec, &id, tampered),
        Err(Error::Conflict)
    ));
    for path in files.keys() {
        let mut incomplete = files.clone();
        incomplete.remove(path);
        let (id, upload) = make_upload(incomplete);
        assert!(AuditBundle::validate_for_track(&spec, &id, upload).is_err());
    }
    let mut invalid = files;
    invalid.insert("results.csv".into(), b"one,two\nonly-one\n".to_vec());
    let (id, upload) = make_upload(invalid);
    assert!(AuditBundle::validate_for_track(&spec, &id, upload).is_err());
}

#[cfg(feature = "brick-disclosure")]
#[test]
fn disclosure_accepts_legacy_and_generic_ids_without_changing_timers() {
    use nexus_core::{epoch, feedback::FeedbackRecord};
    use serde_json::json;

    let subject = json!({"review_ids":["1".repeat(64)], "quoted_finding_ids":[]});
    let legacy = json!({
        "schema_version":"1", "feedback_id":"contact-1", "dandiset_id":"000123",
        "review_ids":subject["review_ids"], "quoted_finding_ids":[], "channel":"email",
        "status":"sent", "recipient":"review@example.org", "first_notified_at":"2026-01-01T00:00:00Z",
        "publish_eligible_at":"2026-01-31T00:00:00Z",
        "events":[{"at":"2026-01-01T00:00:00Z","status":"sent","actor":"reviewer","subject":subject,
            "channel":"email","recipient":"review@example.org"}]
    });
    let now = epoch("2026-01-01T00:00:00Z").unwrap();
    let (record, timers) = FeedbackRecord::validate(&legacy, now).unwrap();
    assert_eq!(record.subject_id, "000123");
    assert_eq!(record.bucket(timers, now + 14 * 86400), "reminder_due");
    assert_eq!(
        record.bucket(timers, now + 30 * 86400),
        "publish_eligible_ghosted"
    );
    let mut generic = legacy.clone();
    generic.as_object_mut().unwrap().remove("dandiset_id");
    generic["subject_id"] = json!("project-2026");
    assert_eq!(
        FeedbackRecord::validate(&generic, now)
            .unwrap()
            .0
            .subject_id,
        "project-2026"
    );
    assert!(FeedbackRecord::check_update(&legacy, &generic).is_err());
    generic["subject_id"] = legacy["dandiset_id"].clone();
    FeedbackRecord::check_update(&legacy, &generic).unwrap();
    generic["dandiset_id"] = legacy["dandiset_id"].clone();
    assert!(FeedbackRecord::validate(&generic, now).is_err());
}

#[cfg(feature = "brick-dandi")]
#[test]
fn dandi_review_preserves_phase_one_contract() {
    use nexus_core::{Error, ReviewBundle, Upload};
    use serde_json::json;

    let report = b"# Review\n".to_vec();
    let doc = json!({
        "schema_version":"1", "dandiset":{"id":"000123","version":"0.261001.1234","name":"Example"},
        "created_at":"2026-10-04T21:00:01Z", "mode":"human", "contributor":{"name":"Reviewer"},
        "sorrel":{"version":"01","rev":"abcdef"}, "skill_rev":"abcdef",
        "thresholds":{"rp_contamination_lo95_max":0.1,"srp_contamination_upper_max":0.1,
            "isi_violation_rate_max_hz":0.5,"presence_ratio_min":0.7,"amplitude_cutoff_max":0.1,
            "epoch_rate_ratio_min":0.25,"epoch_amp_ratio_min":0.5,"drift_correlation_max":0.5},
        "asset_selection":{"policy":"all","n_assets_total":1,"n_nwb_assets":1},
        "assets":[{"asset_id":"asset-one", "path":"one.nwb","size_bytes":40,"encoding":"hdf5",
            "open_status":"ok","pin_verification":"published_version","evidence_level":"spike_times",
            "units_before":10,"good_before":10,"n_good_rp_contaminated":2}],
        "files":[{"path":"report.md","kind":"report_md","sha256":sha256(&report),"size_bytes":report.len()}],
        "models":[],"findings":[],"improvements":[],
    });
    let id = sha256(&canonical_json_bytes(&doc).unwrap());
    let mut upload = Upload {
        doc,
        files: [("report.md".into(), report)].into(),
    };
    let validated = ReviewBundle::validate(&id, upload.clone()).unwrap();
    assert_eq!(validated.review.dandiset.id, "000123");
    upload.files.get_mut("report.md").unwrap()[0] = b'X';
    assert!(matches!(
        ReviewBundle::validate(&id, upload),
        Err(Error::Conflict)
    ));
}
