-- PgStore::migrate backfills old rows using the same Rust projections as new writes.
-- NULL search arrays mark unprojected rows. The sort key itself may be NULL.
ALTER TABLE reviews ADD COLUMN admin_search text[], ADD COLUMN admin_created_at bigint[],
    ADD COLUMN admin_label text;
ALTER TABLE audit_bundles ADD COLUMN admin_search text[], ADD COLUMN admin_created_at bigint[],
    ADD COLUMN admin_label text;
ALTER TABLE principals ADD COLUMN admin_search text[];
ALTER TABLE api_tokens ADD COLUMN admin_search text[];

CREATE FUNCTION nexus_admin_matches(fields text[], needle text)
RETURNS boolean LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
    SELECT EXISTS (SELECT FROM unnest(fields) AS field WHERE strpos(field COLLATE "C", needle) > 0);
$$;

-- Match the UTC timestamp displayed by Rust, including extended years and the
-- numeric fallback outside chrono's supported range. Reduce to a Gregorian
-- 400-year cycle so neither PostgreSQL's date range nor float rounding matters.
CREATE FUNCTION nexus_admin_token_timestamp(epoch bigint, min_epoch bigint, max_epoch bigint)
RETURNS text LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT CASE
        WHEN epoch IS NULL THEN 'never'
        WHEN epoch < min_epoch OR epoch > max_epoch THEN epoch::text
        ELSE (
            SELECT CASE WHEN year BETWEEN 0 AND 9999 THEN lpad(year::text, 4, '0')
                        WHEN year < 0 THEN '-' || lpad(abs(year)::text, greatest(4, length(abs(year)::text)), '0')
                        ELSE '+' || year::text END
                || to_char(stamp, '-MM-DD"t"HH24:MI:SS"z"')
            FROM (
                SELECT extract(year FROM stamp)::bigint + 400 * cycles AS year, stamp
                FROM (
                    SELECT timestamp '1970-01-01' + (epoch - cycles * 12622780800) * interval '1 second' AS stamp, cycles
                    FROM (SELECT floor(epoch::numeric / 12622780800)::bigint AS cycles) AS cycle
                ) AS date_in_cycle
            ) AS date_with_year
        )
    END;
$$;
