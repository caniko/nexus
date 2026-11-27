CREATE DOMAIN nexus_sha256 AS text CHECK (VALUE ~ '^[0-9a-f]{64}$');

CREATE TABLE principals (
    id text PRIMARY KEY,
    issuer text NOT NULL,
    subject text NOT NULL,
    disabled_at bigint,
    UNIQUE (issuer, subject)
);
CREATE TABLE web_sessions (
    id nexus_sha256 PRIMARY KEY,
    principal_id text NOT NULL REFERENCES principals(id),
    csrf text NOT NULL,
    reviewer boolean NOT NULL,
    expires_at bigint NOT NULL
);
CREATE INDEX web_sessions_expiry ON web_sessions (expires_at);
CREATE TABLE api_tokens (
    id text PRIMARY KEY,
    principal_id text NOT NULL REFERENCES principals(id),
    digest nexus_sha256 NOT NULL,
    scopes text[] NOT NULL CHECK (cardinality(scopes) > 0),
    subject_allowlist text[],
    expires_at bigint,
    revoked_at bigint,
    track_scope text[]
);
CREATE INDEX api_tokens_principal ON api_tokens (principal_id);

CREATE TABLE dandisets (
    id text,
    document text,
    track_id text NOT NULL,
    PRIMARY KEY (track_id, id)
);
CREATE TABLE assets (
    dandiset_id text,
    asset_id text,
    track_id text NOT NULL,
    PRIMARY KEY (track_id, dandiset_id, asset_id),
    FOREIGN KEY (track_id, dandiset_id) REFERENCES dandisets(track_id, id)
);
CREATE SEQUENCE review_publication_order;
CREATE TABLE reviews (
    id nexus_sha256,
    dandiset_id text NOT NULL,
    owner text NOT NULL REFERENCES principals(id),
    document json NOT NULL,
    source_created_at text GENERATED ALWAYS AS (document->>'created_at') STORED,
    dandiset_version text GENERATED ALWAYS AS (document#>>'{dandiset,version}') STORED,
    dandiset_name text GENERATED ALWAYS AS (document#>>'{dandiset,name}') STORED,
    mode text GENERATED ALWAYS AS (document->>'mode') STORED,
    cost_usd numeric GENERATED ALWAYS AS ((document#>>'{timing,cost_usd}')::numeric) STORED,
    supersedes nexus_sha256,
    created_at timestamptz NOT NULL,
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','accepted','rejected')),
    published_at bigint CHECK (published_at IS NULL OR state = 'accepted'),
    publication_order bigint UNIQUE,
    published_dandiset_snapshot_text text,
    published_dandiset_name text,
    CHECK ((published_at IS NULL) = (publication_order IS NULL)),
    CHECK (published_at IS NOT NULL OR published_dandiset_snapshot_text IS NULL),
    CHECK (published_dandiset_snapshot_text IS NOT NULL OR published_dandiset_name IS NULL),
    track_id text NOT NULL,
    PRIMARY KEY (track_id, id),
    UNIQUE (track_id, id, dandiset_id),
    FOREIGN KEY (track_id, dandiset_id) REFERENCES dandisets(track_id, id),
    FOREIGN KEY (track_id, supersedes, dandiset_id) REFERENCES reviews(track_id, id, dandiset_id),
    CHECK (supersedes IS NULL OR supersedes <> id)
);
CREATE INDEX reviews_dandiset ON reviews (track_id, dandiset_id);
CREATE INDEX reviews_publication ON reviews (track_id, dandiset_id, publication_order DESC)
    WHERE published_at IS NOT NULL;
CREATE TABLE review_hold_overrides (
    review_id nexus_sha256 NOT NULL,
    principal_id text NOT NULL REFERENCES principals(id),
    at_epoch bigint NOT NULL,
    reason text NOT NULL CHECK (length(btrim(reason)) > 0),
    track_id text NOT NULL,
    FOREIGN KEY (track_id, review_id) REFERENCES reviews(track_id, id)
);
CREATE INDEX reviews_supersedes ON reviews (track_id, supersedes) WHERE published_at IS NOT NULL;
CREATE TABLE review_models (
    review_id nexus_sha256,
    ordinal bigint,
    document json NOT NULL,
    track_id text NOT NULL,
    PRIMARY KEY (track_id, review_id, ordinal),
    FOREIGN KEY (track_id, review_id) REFERENCES reviews(track_id, id)
);
CREATE TABLE review_assets (
    review_id nexus_sha256,
    dandiset_id text NOT NULL,
    asset_id text,
    document json NOT NULL,
    track_id text NOT NULL,
    PRIMARY KEY (track_id, review_id, asset_id),
    FOREIGN KEY (track_id, review_id, dandiset_id) REFERENCES reviews(track_id, id, dandiset_id),
    FOREIGN KEY (track_id, dandiset_id, asset_id) REFERENCES assets(track_id, dandiset_id, asset_id)
);
CREATE TABLE findings (
    review_id nexus_sha256,
    id text,
    asset_id text,
    human_verified boolean NOT NULL,
    document json NOT NULL,
    track_id text NOT NULL,
    PRIMARY KEY (track_id, review_id, id),
    FOREIGN KEY (track_id, review_id, asset_id) REFERENCES review_assets(track_id, review_id, asset_id)
);
CREATE TABLE improvements (
    review_id nexus_sha256,
    id text,
    asset_id text,
    document json NOT NULL,
    track_id text NOT NULL,
    PRIMARY KEY (track_id, review_id, id),
    FOREIGN KEY (track_id, review_id, asset_id) REFERENCES review_assets(track_id, review_id, asset_id)
);
CREATE TABLE feedback (
    id text,
    dandiset_id text NOT NULL,
    document json NOT NULL,
    status text NOT NULL CHECK (status IN
        ('drafted','sent','reminded','acknowledged','accepted','republished','declined','no_response_published')),
    first_notified_epoch bigint,
    reminder_due_epoch bigint,
    publish_eligible_epoch bigint,
    extension_until_epoch bigint,
    track_id text NOT NULL,
    PRIMARY KEY (track_id, id),
    UNIQUE (track_id, id, dandiset_id),
    FOREIGN KEY (track_id, dandiset_id) REFERENCES dandisets(track_id, id)
);
CREATE TABLE feedback_events (
    feedback_id text,
    ordinal bigint,
    at_epoch bigint NOT NULL,
    document json NOT NULL,
    track_id text NOT NULL,
    PRIMARY KEY (track_id, feedback_id, ordinal),
    FOREIGN KEY (track_id, feedback_id) REFERENCES feedback(track_id, id)
);
CREATE TABLE feedback_reviews (
    feedback_id text,
    review_id nexus_sha256,
    dandiset_id text NOT NULL,
    track_id text NOT NULL,
    PRIMARY KEY (track_id, feedback_id, review_id),
    -- References can precede their reviews. The store checks the subject when
    -- either side arrives and publication/public reads match both identifiers.
    FOREIGN KEY (track_id, feedback_id, dandiset_id) REFERENCES feedback(track_id, id, dandiset_id)
);
CREATE INDEX feedback_reviews_review ON feedback_reviews (track_id, review_id);

CREATE VIEW v_public_feedback AS
SELECT f.* FROM feedback f
WHERE f.status IN ('republished', 'no_response_published')
  AND EXISTS (SELECT 1 FROM feedback_reviews fr WHERE (fr.track_id, fr.feedback_id) = (f.track_id, f.id))
  AND NOT EXISTS (
      SELECT 1 FROM feedback_reviews fr LEFT JOIN reviews r
        ON (r.track_id, r.id, r.dandiset_id) = (fr.track_id, fr.review_id, fr.dandiset_id)
      WHERE (fr.track_id, fr.feedback_id) = (f.track_id, f.id) AND r.published_at IS NULL
  );

CREATE TABLE artifacts (
    sha256 nexus_sha256 PRIMARY KEY,
    data bytea NOT NULL CHECK (octet_length(data) <= 16777216)
);
CREATE TABLE review_artifacts (
    review_id nexus_sha256,
    path text,
    kind text NOT NULL,
    sha256 nexus_sha256 NOT NULL REFERENCES artifacts(sha256),
    track_id text NOT NULL,
    PRIMARY KEY (track_id, review_id, path),
    FOREIGN KEY (track_id, review_id) REFERENCES reviews(track_id, id)
);
CREATE INDEX review_artifacts_sha ON review_artifacts (track_id, sha256);
CREATE TABLE audit_bundles (
    id nexus_sha256,
    owner text NOT NULL REFERENCES principals(id),
    document json NOT NULL,
    created_at timestamptz NOT NULL,
    published_at bigint,
    track_id text NOT NULL,
    PRIMARY KEY (track_id, id)
);
CREATE TABLE audit_artifacts (
    bundle_id nexus_sha256,
    path text,
    kind text NOT NULL,
    sha256 nexus_sha256 NOT NULL REFERENCES artifacts(sha256),
    track_id text NOT NULL,
    PRIMARY KEY (track_id, bundle_id, path),
    FOREIGN KEY (track_id, bundle_id) REFERENCES audit_bundles(track_id, id)
);
CREATE INDEX audit_artifacts_sha ON audit_artifacts (track_id, sha256);

CREATE VIEW v_latest_reviews AS
SELECT r.*
FROM reviews r
WHERE r.published_at IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM reviews newer
                  WHERE newer.track_id = r.track_id AND newer.supersedes = r.id AND newer.published_at IS NOT NULL);

CREATE VIEW v_public_dandiset_metadata AS
SELECT DISTINCT ON (track_id, dandiset_id) track_id, dandiset_id, published_dandiset_snapshot_text, published_dandiset_name
FROM reviews WHERE published_at IS NOT NULL
ORDER BY track_id, dandiset_id, publication_order DESC;

-- The ordered signature is also the Rust/TSV column contract (db.rs).
CREATE VIEW v_result_table (
    track_id,
    review_id, dandiset_id, version, dandiset_name, created_at, mode,
    asset_id, path, size_bytes, encoding, open_status, pin_verification, evidence_level,
    sample_rate_hz, analysis_sample_rate_hz, duration_s, n_channels,
    units_before, good_before, mua_before, noise_before, unlabeled_before,
    units_after, good_after, mua_after, noise_after,
    n_merges, n_splits, n_removed, n_relabelled, n_rp_contaminated, n_good_rp_contaminated,
    n_rp_screened, n_good_rp_screened, n_isi_rate_flagged, n_low_presence, n_unstable,
    n_amp_cutoff, n_noise_as_good, median_quality_before, median_quality_after,
    nwbi_critical, nwbi_violation, nwbi_suggestion, n_findings, n_verified_findings
) AS
SELECT r.track_id, r.id, r.dandiset_id, r.dandiset_version,
        COALESCE(d.published_dandiset_name, r.dandiset_name, r.dandiset_id),
        r.source_created_at, r.mode, x.asset_id,
        x.document->>'path', (x.document->>'size_bytes')::bigint, x.document->>'encoding',
        x.document->>'open_status', x.document->>'pin_verification', x.document->>'evidence_level',
        x.document->>'sample_rate_hz', x.document->>'analysis_sample_rate_hz', x.document->>'duration_s',
        (x.document->>'n_channels')::bigint,
        (x.document->>'units_before')::bigint, (x.document->>'good_before')::bigint,
        (x.document->>'mua_before')::bigint, (x.document->>'noise_before')::bigint,
        (x.document->>'unlabeled_before')::bigint, (x.document->>'units_after')::bigint,
        (x.document->>'good_after')::bigint, (x.document->>'mua_after')::bigint, (x.document->>'noise_after')::bigint,
        (x.document->>'n_merges')::bigint, (x.document->>'n_splits')::bigint,
        (x.document->>'n_removed')::bigint, (x.document->>'n_relabelled')::bigint,
        (x.document->>'n_rp_contaminated')::bigint, (x.document->>'n_good_rp_contaminated')::bigint,
        (x.document->>'n_rp_screened')::bigint, (x.document->>'n_good_rp_screened')::bigint,
        (x.document->>'n_isi_rate_flagged')::bigint, (x.document->>'n_low_presence')::bigint,
        (x.document->>'n_unstable')::bigint, (x.document->>'n_amp_cutoff')::bigint,
        (x.document->>'n_noise_as_good')::bigint, x.document->>'median_quality_before',
        x.document->>'median_quality_after', (x.document->>'nwbi_critical')::bigint,
        (x.document->>'nwbi_violation')::bigint, (x.document->>'nwbi_suggestion')::bigint,
        (SELECT count(*) FROM findings f WHERE f.track_id = r.track_id AND f.review_id = r.id AND f.asset_id = x.asset_id),
        (SELECT count(*) FROM findings f WHERE f.track_id = r.track_id AND f.review_id = r.id AND f.asset_id = x.asset_id AND f.human_verified)
FROM v_latest_reviews r JOIN review_assets x ON (x.track_id, x.review_id) = (r.track_id, r.id)
 LEFT JOIN v_public_dandiset_metadata d ON (d.track_id, d.dandiset_id) = (r.track_id, r.dandiset_id);

CREATE VIEW v_disclosure_queue AS
WITH clock(now) AS (SELECT EXTRACT(EPOCH FROM date_trunc('second', CURRENT_TIMESTAMP))::bigint)
SELECT f.*, CASE
    WHEN status IN ('republished','no_response_published') THEN 'published'
    WHEN status IN ('accepted','acknowledged') AND clock.now < extension_until_epoch THEN 'extended'
    WHEN status IN ('accepted','acknowledged','declined') THEN 'resolved'
    WHEN status IN ('sent','reminded') AND clock.now >= publish_eligible_epoch THEN 'publish_eligible_ghosted'
    WHEN status = 'sent' AND clock.now >= reminder_due_epoch THEN 'reminder_due'
    ELSE 'in_grace_period'
END AS bucket
FROM feedback f CROSS JOIN clock;
