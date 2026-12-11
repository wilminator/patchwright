-- Central management of the gateway addresses agents dial (docs/agent.md,
-- "Changing the gateway address").

-- +goose Up

-- The fleet-wide address list (host:port, primary first). A single row
-- (id = 1). While there is no row, the list comes from
-- PATCHWRIGHT_GATEWAY_PUBLIC_ADDR; once an admin saves a list in the UI or
-- API, the stored one wins, so a later restart does not undo the change.
CREATE TABLE gateway_settings (
    id          smallint PRIMARY KEY CHECK (id = 1),
    servers     text[] NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    updated_by  text NOT NULL DEFAULT ''
);

-- Per-agent override of that list (NULL = use the fleet-wide list), e.g.
-- for a branch office that must use its own relay address.
ALTER TABLE agents ADD COLUMN gateway_servers text[];

-- +goose Down
ALTER TABLE agents DROP COLUMN gateway_servers;
DROP TABLE gateway_settings;
