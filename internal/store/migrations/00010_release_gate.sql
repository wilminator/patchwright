-- +goose Up
ALTER TABLE servers ADD COLUMN IF NOT EXISTS release_notice text NOT NULL DEFAULT '';
ALTER TABLE servers ADD COLUMN IF NOT EXISTS release_target text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE servers DROP COLUMN release_notice;
ALTER TABLE servers DROP COLUMN release_target;
