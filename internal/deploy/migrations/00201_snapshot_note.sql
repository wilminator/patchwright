-- Why a server was patched without a snapshot (plan option
-- snapshot_required=false and no snapshot source for that server).

-- +goose Up
ALTER TABLE deployment_servers ADD COLUMN snapshot_note TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE deployment_servers DROP COLUMN snapshot_note;
