-- 00005_group_dependencies_ha.sql: groups as reboot-dependency endpoints,
-- and HA-cluster groups that reboot one (or N) member at a time.
--
-- A dependency end is now either a server or a group (exactly one per
-- side). A group end means "every current member", so a rule keeps working
-- as membership changes; the planner expands it at deployment start
-- (model.ExpandRebootDependencies). The old primary key could not hold
-- NULLs, so uniqueness moves to an expression index.

-- +goose Up
ALTER TABLE reboot_dependencies DROP CONSTRAINT reboot_dependencies_pkey;
ALTER TABLE reboot_dependencies
    ALTER COLUMN before_server_id DROP NOT NULL,
    ALTER COLUMN after_server_id DROP NOT NULL,
    ADD COLUMN id bigserial PRIMARY KEY,
    ADD COLUMN before_group_id bigint REFERENCES groups (id) ON DELETE CASCADE,
    ADD COLUMN after_group_id  bigint REFERENCES groups (id) ON DELETE CASCADE,
    ADD CONSTRAINT reboot_dependencies_before_one CHECK (num_nonnulls(before_server_id, before_group_id) = 1),
    ADD CONSTRAINT reboot_dependencies_after_one  CHECK (num_nonnulls(after_server_id, after_group_id) = 1),
    ADD CONSTRAINT reboot_dependencies_group_self CHECK (before_group_id <> after_group_id);
CREATE UNIQUE INDEX reboot_dependencies_edge_uq ON reboot_dependencies (
    COALESCE(before_server_id, 0), COALESCE(before_group_id, 0),
    COALESCE(after_server_id, 0), COALESCE(after_group_id, 0));
CREATE INDEX reboot_dependencies_before_group_idx ON reboot_dependencies (before_group_id) WHERE before_group_id IS NOT NULL;
CREATE INDEX reboot_dependencies_after_group_idx ON reboot_dependencies (after_group_id) WHERE after_group_id IS NOT NULL;

-- HA cluster: members reboot rolling while the redundancy rule holds
-- (model.Redundancy: "N+1", "Majority", "3"); a rebooted node counts as
-- online again settle_seconds after it answers, once validated. Optional
-- drain/validation/resume scripts are validation_scripts ids (latest version pinned
-- when a deployment starts; no FK, they live in the deploy schema).
--
-- default_credential_id: shared setting for members that have no
-- credential of their own (see store.effectiveCredential).
ALTER TABLE groups
    ADD COLUMN ha_cluster            boolean NOT NULL DEFAULT false,
    ADD COLUMN redundancy            text    NOT NULL DEFAULT 'N+1',
    ADD COLUMN settle_seconds        integer NOT NULL DEFAULT 300 CHECK (settle_seconds >= 0),
    ADD COLUMN drain_script_id       bigint,
    ADD COLUMN validation_script_id  bigint,
    ADD COLUMN resume_script_id      bigint,
    ADD COLUMN default_credential_id bigint REFERENCES credentials (id) ON DELETE SET NULL;

-- +goose Down
ALTER TABLE groups
    DROP COLUMN ha_cluster, DROP COLUMN redundancy, DROP COLUMN settle_seconds,
    DROP COLUMN drain_script_id, DROP COLUMN validation_script_id, DROP COLUMN resume_script_id, DROP COLUMN default_credential_id;
DELETE FROM reboot_dependencies WHERE before_server_id IS NULL OR after_server_id IS NULL;
DROP INDEX reboot_dependencies_edge_uq;
ALTER TABLE reboot_dependencies
    DROP CONSTRAINT reboot_dependencies_before_one,
    DROP CONSTRAINT reboot_dependencies_after_one,
    DROP CONSTRAINT reboot_dependencies_group_self,
    DROP COLUMN before_group_id, DROP COLUMN after_group_id,
    DROP COLUMN id;
ALTER TABLE reboot_dependencies
    ALTER COLUMN before_server_id SET NOT NULL,
    ALTER COLUMN after_server_id SET NOT NULL,
    ADD PRIMARY KEY (before_server_id, after_server_id);
