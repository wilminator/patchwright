-- HA-cluster policies frozen at deployment start (deploy/cluster.go).

-- +goose Up
ALTER TABLE deployments ADD COLUMN clusters JSONB NOT NULL DEFAULT '[]';

-- +goose Down
ALTER TABLE deployments DROP COLUMN clusters;
