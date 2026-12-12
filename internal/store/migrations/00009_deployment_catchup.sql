-- 00009_deployment_catchup.sql: the job that keeps installing until nothing
-- is left (a plan with install.until_caught_up).

-- +goose Up
ALTER TABLE deployment_servers ADD COLUMN catchup_job_id bigint;

-- +goose Down
ALTER TABLE deployment_servers DROP COLUMN catchup_job_id;
