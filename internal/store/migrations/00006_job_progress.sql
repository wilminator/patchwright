-- 00006_job_progress.sql: live, structured progress of a running job
-- (phase, update N of M, percent), read by the job page, the server page
-- and deployment rows.

-- +goose Up
ALTER TABLE jobs ADD COLUMN progress jsonb;

-- +goose Down
ALTER TABLE jobs DROP COLUMN progress;
