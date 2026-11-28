ALTER TABLE api_tokens
    ADD COLUMN managed_name text,
    ADD COLUMN managed_output_path text,
    ADD CONSTRAINT api_tokens_managed_pair CHECK ((managed_name IS NULL) = (managed_output_path IS NULL));

CREATE INDEX api_tokens_managed_active
    ON api_tokens (managed_name)
    WHERE managed_name IS NOT NULL AND revoked_at IS NULL;
