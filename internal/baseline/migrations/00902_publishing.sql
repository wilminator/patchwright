-- Auto-publish: a baseline can name a source group; a successful deployment
-- on that group saves a new revision, optionally waiting for approval.

-- +goose Up
ALTER TABLE baselines
    ADD COLUMN source_group_id   bigint REFERENCES groups (id) ON DELETE SET NULL,
    ADD COLUMN require_approval  boolean NOT NULL DEFAULT false;

-- A revision that waits for approval is not used by anything yet.
ALTER TABLE baseline_revisions
    ADD COLUMN approved    boolean     NOT NULL DEFAULT true,
    ADD COLUMN approved_by text        NOT NULL DEFAULT '',
    ADD COLUMN approved_at timestamptz;

-- +goose Down
ALTER TABLE baseline_revisions DROP COLUMN approved_at, DROP COLUMN approved_by, DROP COLUMN approved;
ALTER TABLE baselines DROP COLUMN require_approval, DROP COLUMN source_group_id;
