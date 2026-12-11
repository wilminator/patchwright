-- IANA time zone of the server, recorded by each scan (empty until scanned).
-- Maintenance and reboot windows set to "the server's local time" use it.

-- +goose Up
ALTER TABLE servers ADD COLUMN timezone TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE servers DROP COLUMN timezone;
