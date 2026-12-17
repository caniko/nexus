ALTER TABLE web_sessions
    ADD COLUMN pilot boolean NOT NULL DEFAULT false,
    ADD COLUMN phemus_user boolean NOT NULL DEFAULT false,
    ADD COLUMN verified_email text;

CREATE TABLE pilot_workspaces (
    slug text PRIMARY KEY CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    title text NOT NULL CHECK (length(btrim(title)) > 0),
    organization text NOT NULL CHECK (length(btrim(organization)) > 0),
    status text NOT NULL DEFAULT 'provisioned'
        CHECK (status IN ('provisioned', 'active', 'delivering', 'completed', 'archived')),
    onboarding_summary text NOT NULL DEFAULT '',
    scope_notes text NOT NULL DEFAULT '',
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL
);

CREATE TABLE pilot_memberships (
    workspace_slug text NOT NULL REFERENCES pilot_workspaces(slug) ON DELETE CASCADE,
    match_kind text NOT NULL CHECK (match_kind IN ('subject', 'email')),
    match_value text NOT NULL CHECK (length(btrim(match_value)) > 0),
    role_label text NOT NULL DEFAULT 'pilot' CHECK (length(btrim(role_label)) > 0),
    created_at bigint NOT NULL,
    PRIMARY KEY (workspace_slug, match_kind, match_value)
);

CREATE INDEX pilot_memberships_lookup
    ON pilot_memberships (match_kind, match_value);

CREATE TABLE pilot_deliverables (
    id text NOT NULL CHECK (id ~ '^[a-z0-9][a-z0-9._-]{0,127}$'),
    workspace_slug text NOT NULL REFERENCES pilot_workspaces(slug) ON DELETE CASCADE,
    title text NOT NULL CHECK (length(btrim(title)) > 0),
    summary text NOT NULL DEFAULT '',
    filename text NOT NULL CHECK (length(btrim(filename)) > 0),
    content_type text NOT NULL DEFAULT 'application/octet-stream',
    sha256 nexus_sha256 NOT NULL,
    size_bytes bigint NOT NULL CHECK (size_bytes >= 0),
    data bytea NOT NULL,
    created_at bigint NOT NULL,
    PRIMARY KEY (workspace_slug, id)
);

CREATE INDEX pilot_deliverables_workspace
    ON pilot_deliverables (workspace_slug, created_at DESC, id);
