-- Snapshot policy (docs/snapshots.md#snapshot-policy): whether and how a
-- server is snapshotted before patching. A server row overrides the
-- defaults of its groups; no row anywhere means mode "auto" (the behaviour
-- before policies existed). Own tables, so the groups table is untouched.

-- +goose Up
CREATE TABLE server_snapshot_policy (
    server_id   BIGINT PRIMARY KEY REFERENCES servers (id) ON DELETE CASCADE,
    mode        TEXT   NOT NULL CHECK (mode IN ('auto', 'none', 'hypervisor', 'os')),
    provider_id BIGINT REFERENCES snapshot_providers (id) ON DELETE RESTRICT,
    method      TEXT   NOT NULL DEFAULT '',
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX server_snapshot_policy_provider_idx ON server_snapshot_policy (provider_id);

CREATE TABLE group_snapshot_policy (
    group_id    BIGINT PRIMARY KEY REFERENCES groups (id) ON DELETE CASCADE,
    mode        TEXT   NOT NULL CHECK (mode IN ('auto', 'none', 'hypervisor', 'os')),
    provider_id BIGINT REFERENCES snapshot_providers (id) ON DELETE RESTRICT,
    method      TEXT   NOT NULL DEFAULT '',
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX group_snapshot_policy_provider_idx ON group_snapshot_policy (provider_id);

-- +goose Down
DROP TABLE group_snapshot_policy;
DROP TABLE server_snapshot_policy;
