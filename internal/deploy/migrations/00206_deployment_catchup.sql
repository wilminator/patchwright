-- The job that keeps installing until nothing is left (a plan with
-- install.until_caught_up). IF NOT EXISTS: databases that ran the earlier
-- core migration 00009 already have the column.

-- +goose Up
ALTER TABLE deployment_servers ADD COLUMN IF NOT EXISTS catchup_job_id bigint;

-- +goose Down
ALTER TABLE deployment_servers DROP COLUMN IF EXISTS catchup_job_id;
