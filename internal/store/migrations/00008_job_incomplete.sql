-- 00008_job_incomplete.sql: the job status "incomplete", for an install in
-- which some updates went in and some did not.

-- +goose Up
ALTER TABLE jobs DROP CONSTRAINT jobs_status_check;
ALTER TABLE jobs ADD CONSTRAINT jobs_status_check
    CHECK (status IN ('queued', 'running', 'succeeded', 'incomplete', 'failed', 'cancelled'));

-- +goose Down
UPDATE jobs SET status = 'failed' WHERE status = 'incomplete';
ALTER TABLE jobs DROP CONSTRAINT jobs_status_check;
ALTER TABLE jobs ADD CONSTRAINT jobs_status_check
    CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled'));
