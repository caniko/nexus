ALTER TABLE api_tokens
    ADD COLUMN managed_name text,
    ADD COLUMN managed_output_path text,
    ADD COLUMN managed_cleaned_at bigint,
    ADD COLUMN managed_reader_gid bigint,
    ADD CONSTRAINT api_tokens_managed_pair CHECK (
        (managed_name IS NULL) = (managed_output_path IS NULL)
        AND (managed_name IS NOT NULL OR managed_cleaned_at IS NULL)
        AND (managed_reader_gid IS NULL OR (managed_name IS NOT NULL AND managed_reader_gid >= 0 AND managed_reader_gid <= 4294967295))
    );

CREATE INDEX api_tokens_managed_active
    ON api_tokens (managed_name)
    WHERE managed_name IS NOT NULL AND revoked_at IS NULL;

CREATE INDEX api_tokens_managed_uncleaned
    ON api_tokens (id)
    WHERE managed_name IS NOT NULL AND revoked_at IS NOT NULL AND managed_cleaned_at IS NULL;
