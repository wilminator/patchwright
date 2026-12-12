-- Servers whose installs were explicitly allowed to go ahead without a real
-- snapshot although their updates cannot be undone (deploy/preflight.go).

-- +goose Up
ALTER TABLE deployments ADD COLUMN acknowledged JSONB NOT NULL DEFAULT '[]';

-- +goose Down
ALTER TABLE deployments DROP COLUMN acknowledged;
