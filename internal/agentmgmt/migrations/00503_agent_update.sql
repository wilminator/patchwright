-- Self-update (docs/agent.md, "Updating agents"): what each agent can do
-- (its Hello features), the outcome of its last update as it reported it,
-- and the update an operator last requested, so the UI can show
-- "updating", "updated" or "rolled back" without a live tunnel.

-- +goose Up
ALTER TABLE agents
    ADD COLUMN features text[],
    ADD COLUMN update_report jsonb,
    ADD COLUMN update_target text,
    ADD COLUMN update_from text,
    ADD COLUMN update_requested_at timestamptz,
    ADD COLUMN update_requested_by text;

-- +goose Down
ALTER TABLE agents
    DROP COLUMN features, DROP COLUMN update_report, DROP COLUMN update_target,
    DROP COLUMN update_from, DROP COLUMN update_requested_at, DROP COLUMN update_requested_by;
