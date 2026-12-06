-- Retain oversized legacy rows, but do not load them into public responses.
-- The byte limit matches LIVE_JSON_BYTES in nexus-server/src/live.rs.
ALTER TABLE live_values ADD COLUMN payload_within_budget BOOLEAN GENERATED ALWAYS AS (
    octet_length(value_json::text)::bigint + octet_length(provenance_json::text) <= 2097152
) STORED;
ALTER TABLE live_value_history ADD COLUMN payload_within_budget BOOLEAN GENERATED ALWAYS AS (
    octet_length(value_json::text) <= 2097152
) STORED;
ALTER TABLE developments ADD COLUMN payload_within_budget BOOLEAN GENERATED ALWAYS AS (
    octet_length(payload_json::text)::bigint + octet_length(tags::text) <= 2097152
) STORED;
