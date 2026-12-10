-- Device import (docs/importing-servers.md). Numbered 00400+ so this
-- package's migrations never collide with another package's; they run
-- with their own goose version table. Requires the core "servers" and
-- "credentials" tables.

-- +goose Up

-- A saved, re-runnable source: an Active Directory domain or a cloud /
-- hypervisor account. CSV uploads are one-off and are not saved here.
CREATE TABLE import_sources (
    id               BIGSERIAL PRIMARY KEY,
    name             TEXT        NOT NULL UNIQUE,
    kind             TEXT        NOT NULL CHECK (kind IN ('ad', 'aws', 'azure', 'vmware', 'nutanix')),
    -- Kind-specific options (base DN, regions, filters...). Never secrets.
    settings         JSONB       NOT NULL DEFAULT '{}'::jsonb,
    -- AD bind account: a core credential, so its password is sealed by the
    -- vault like every other credential. SET NULL rather than RESTRICT so
    -- deleting a credential never fails because of an import source; the
    -- source then reports "no credential" on its next run.
    credential_id    BIGINT      REFERENCES credentials (id) ON DELETE SET NULL,
    -- Cloud sources reuse a snapshot provider's endpoint and secret. Not a
    -- foreign key so this package does not depend on the snapshot
    -- package's migrations having run first; checked when the source runs.
    provider_id      BIGINT,
    -- Default apply options (credential, transports, group, tags...).
    defaults         JSONB       NOT NULL DEFAULT '{}'::jsonb,
    -- Scheduled re-sync: 0 = manual only.
    interval_minutes INTEGER     NOT NULL DEFAULT 0 CHECK (interval_minutes >= 0),
    -- Scheduled runs apply "new" candidates automatically when true;
    -- otherwise they only preview, and the admin reviews the result.
    auto_add         BOOLEAN     NOT NULL DEFAULT false,
    next_run_at      TIMESTAMPTZ,
    last_run_id      BIGINT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX import_sources_due ON import_sources (next_run_at) WHERE interval_minutes > 0;

-- One preview or apply. Previews keep their items so an apply can act on
-- exactly what the admin reviewed (and so a CSV need not be re-uploaded).
CREATE TABLE import_runs (
    id           BIGSERIAL PRIMARY KEY,
    source_id    BIGINT      REFERENCES import_sources (id) ON DELETE SET NULL,
    origin       TEXT        NOT NULL,
    mode         TEXT        NOT NULL CHECK (mode IN ('preview', 'apply')),
    trigger      TEXT        NOT NULL CHECK (trigger IN ('manual', 'schedule')),
    status       TEXT        NOT NULL CHECK (status IN ('ok', 'error')),
    summary      JSONB       NOT NULL DEFAULT '{}'::jsonb,
    items        JSONB       NOT NULL DEFAULT '[]'::jsonb,
    missing      JSONB       NOT NULL DEFAULT '[]'::jsonb,
    error        TEXT        NOT NULL DEFAULT '',
    requested_by TEXT        NOT NULL DEFAULT '',
    started_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX import_runs_source ON import_runs (source_id, id DESC);

-- "Server N is the machine <origin> calls <external_id>". This is what
-- makes re-runs idempotent and lets a re-IP'd VM be followed. A server
-- may have several links (e.g. found in AD and in vSphere).
CREATE TABLE import_links (
    origin       TEXT        NOT NULL,
    external_id  TEXT        NOT NULL,
    server_id    BIGINT      NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    source_id    BIGINT      REFERENCES import_sources (id) ON DELETE SET NULL,
    -- What the source called the machine at the last apply. A later run
    -- follows a rename/re-IP only while the server still has these values,
    -- so edits an admin made in Patchwright are never overwritten.
    reported_name    TEXT    NOT NULL DEFAULT '',
    reported_address TEXT    NOT NULL DEFAULT '',
    first_seen   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (origin, external_id)
);

CREATE INDEX import_links_server ON import_links (server_id);

-- +goose Down
DROP TABLE import_links;
DROP TABLE import_runs;
DROP TABLE import_sources;
