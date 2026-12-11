-- Import source kinds are no longer listed in a CHECK constraint.
--
-- The original list ('ad', 'aws', 'azure', 'vmware', 'nutanix') rejected
-- the later "hyperv", "kvm" and "truenas" sources when they were saved.
-- Same reasoning as snapshot migration 00310: the Go registry
-- (importer.Register / Service.validate) already rejects unknown kinds when
-- a source is saved, and a CHECK list would need a migration for every new
-- kind.

-- +goose Up
ALTER TABLE import_sources DROP CONSTRAINT IF EXISTS import_sources_kind_check;

-- +goose Down
DELETE FROM import_sources WHERE kind NOT IN ('ad', 'aws', 'azure', 'vmware', 'nutanix');
ALTER TABLE import_sources ADD CONSTRAINT import_sources_kind_check CHECK (kind IN ('ad', 'aws', 'azure', 'vmware', 'nutanix'));
