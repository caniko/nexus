CREATE TABLE live_values (
    track_id TEXT NOT NULL,
    key TEXT NOT NULL,
    source_origin TEXT NOT NULL,
    value_json JSONB NOT NULL,
    value_type TEXT NOT NULL,
    unit TEXT,
    label TEXT,
    as_of TIMESTAMPTZ NOT NULL,
    observed_at TIMESTAMPTZ NOT NULL,
    revision TEXT NOT NULL,
    source_url TEXT,
    ttl_secs INTEGER CHECK (ttl_secs >= 0),
    provenance_json JSONB NOT NULL,
    is_public BOOLEAN NOT NULL,
    hop_count INTEGER NOT NULL DEFAULT 0 CHECK (hop_count >= 0),
    PRIMARY KEY (track_id, key)
);

CREATE TABLE live_value_history (
    id BIGSERIAL PRIMARY KEY,
    track_id TEXT NOT NULL,
    key TEXT NOT NULL,
    revision TEXT NOT NULL,
    value_json JSONB NOT NULL,
    as_of TIMESTAMPTZ NOT NULL,
    observed_at TIMESTAMPTZ NOT NULL,
    is_public BOOLEAN NOT NULL
);
CREATE INDEX live_value_history_key ON live_value_history (track_id, key, id DESC);

CREATE TABLE developments (
    seq BIGSERIAL PRIMARY KEY,
    id TEXT NOT NULL,
    track_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    canonical_url TEXT NOT NULL,
    source_origin TEXT NOT NULL,
    hop_count INTEGER NOT NULL DEFAULT 0 CHECK (hop_count >= 0),
    occurred_at TIMESTAMPTZ NOT NULL,
    tags JSONB NOT NULL DEFAULT '[]',
    payload_json JSONB NOT NULL DEFAULT '{}',
    is_public BOOLEAN NOT NULL DEFAULT TRUE,
    UNIQUE(source_origin, id)
);
CREATE INDEX developments_public_track_seq ON developments (track_id, seq) WHERE is_public;

CREATE TABLE ship_state (
    target_id TEXT PRIMARY KEY,
    last_acked_seq BIGINT NOT NULL DEFAULT 0,
    last_values_digest TEXT,
    last_shipped_at TIMESTAMPTZ,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ,
    last_error TEXT,
    state_version BIGINT NOT NULL DEFAULT 0
);
