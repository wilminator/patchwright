-- OS-level snapshots (internal/snapshot/ossnap, docs/snapshots.md).
--
-- The kind CHECK constraint is dropped rather than extended: the Go
-- registry (snapshot.Register / snapshot.New) already rejects unknown kinds
-- when a provider is saved, and a CHECK list would need a migration (and
-- cause merge conflicts) for every new provider kind.
--
-- At most one "os" provider may exist: it is the automatic fallback for
-- every server without a hypervisor/cloud target, so two would make the
-- choice ambiguous.

-- +goose Up
ALTER TABLE snapshot_providers DROP CONSTRAINT IF EXISTS snapshot_providers_kind_check;
CREATE UNIQUE INDEX snapshot_providers_one_os_idx ON snapshot_providers ((kind)) WHERE kind = 'os';

-- +goose Down
DROP INDEX IF EXISTS snapshot_providers_one_os_idx;
DELETE FROM snapshots WHERE provider_id IN (SELECT id FROM snapshot_providers WHERE kind = 'os');
DELETE FROM server_snapshot_targets WHERE provider_id IN (SELECT id FROM snapshot_providers WHERE kind = 'os');
DELETE FROM snapshot_providers WHERE kind = 'os';
ALTER TABLE snapshot_providers ADD CONSTRAINT snapshot_providers_kind_check CHECK (kind IN ('vmware', 'nutanix', 'aws', 'azure'));
