-- Keep the admin page guards and batch scans off the projected rows.
CREATE INDEX reviews_admin_unprojected ON reviews (track_id, id) WHERE admin_search IS NULL;
CREATE INDEX audit_bundles_admin_unprojected ON audit_bundles (track_id, id) WHERE admin_search IS NULL;
CREATE INDEX principals_admin_unprojected ON principals (id) WHERE admin_search IS NULL;
CREATE INDEX api_tokens_admin_unprojected ON api_tokens (id) WHERE admin_search IS NULL;
