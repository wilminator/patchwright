-- Snapshot providers (Phase 2, docs/snapshots.md). Numbered 00300+ so this
-- package's migrations never collide with the core store's.
-- Requires the core "servers" table.

-- +goose Up
CREATE TABLE snapshot_providers (
    id                 BIGSERIAL PRIMARY KEY,
    name               TEXT        NOT NULL UNIQUE,
    kind               TEXT        NOT NULL CHECK (kind IN ('vmware', 'nutanix', 'aws', 'azure')),
    settings           JSONB       NOT NULL DEFAULT '{}'::jsonb,
    retention_hours    INTEGER     NOT NULL DEFAULT 0 CHECK (retention_hours >= 0),
    -- Kind-specific JSON secret sealed by internal/vault (envelope
    -- encryption). Both NULL when the provider uses ambient credentials.
    secret_ciphertext  BYTEA,
    secret_wrapped_key BYTEA,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Which provider owns a server's VM, plus optional explicit ids so Locate
-- does not have to guess from the IP/hostname. One row per server.
CREATE TABLE server_snapshot_targets (
    server_id      BIGINT PRIMARY KEY REFERENCES servers (id) ON DELETE CASCADE,
    provider_id    BIGINT NOT NULL REFERENCES snapshot_providers (id) ON DELETE RESTRICT,
    vm_id          TEXT   NOT NULL DEFAULT '',
    vm_name        TEXT   NOT NULL DEFAULT '',
    instance_uuid  TEXT   NOT NULL DEFAULT '',
    region         TEXT   NOT NULL DEFAULT '',
    resource_group TEXT   NOT NULL DEFAULT '',
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX server_snapshot_targets_provider_idx ON server_snapshot_targets (provider_id);

-- Record of every snapshot taken. server_id is SET NULL on server delete
-- (not CASCADE) so we never lose track of a cloud snapshot that still
-- costs money; the pruner and admins can still delete it.
CREATE TABLE snapshots (
    id           BIGSERIAL PRIMARY KEY,
    server_id    BIGINT REFERENCES servers (id) ON DELETE SET NULL,
    provider_id  BIGINT NOT NULL REFERENCES snapshot_providers (id) ON DELETE RESTRICT,
    label        TEXT   NOT NULL DEFAULT '',
    status       TEXT   NOT NULL CHECK (status IN ('creating', 'ready', 'reverting', 'reverted', 'deleting', 'deleted', 'failed')),
    ref          JSONB,  -- snapshot.SnapshotRef once taken
    error        TEXT   NOT NULL DEFAULT '',
    requested_by TEXT   NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    reverted_at  TIMESTAMPTZ,
    deleted_at   TIMESTAMPTZ
);
CREATE INDEX snapshots_server_idx ON snapshots (server_id, created_at DESC);
CREATE INDEX snapshots_live_idx ON snapshots (provider_id, created_at) WHERE status IN ('ready', 'reverted', 'failed');

-- +goose Down
DROP TABLE snapshots;
DROP TABLE server_snapshot_targets;
DROP TABLE snapshot_providers;
