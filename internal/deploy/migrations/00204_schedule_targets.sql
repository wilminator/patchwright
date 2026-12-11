-- A schedule may name its own targets (groups and/or servers). When it does
-- they replace the plan's targets for the runs it starts; empty = use the plan's.

-- +goose Up
ALTER TABLE deployment_schedules
    ADD COLUMN target_group_ids  BIGINT[] NOT NULL DEFAULT '{}',
    ADD COLUMN target_server_ids BIGINT[] NOT NULL DEFAULT '{}';

-- +goose Down
ALTER TABLE deployment_schedules DROP COLUMN target_group_ids, DROP COLUMN target_server_ids;
