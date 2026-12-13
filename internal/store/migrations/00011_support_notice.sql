-- +goose Up
ALTER TABLE servers ADD COLUMN IF NOT EXISTS support_notice text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE servers DROP COLUMN support_notice;
