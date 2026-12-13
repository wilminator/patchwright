-- Opt-in "server is back" callbacks for reboot jobs (docs/reboot-callback.md).
-- Only a hash of the token is stored. A row is single-use: the first valid
-- report fills in reported_at and later ones are refused.

-- +goose Up
CREATE TABLE reboot_callbacks (
    token_hash    bytea PRIMARY KEY,
    server_id     bigint NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    job_id        bigint NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL,
    reported_at   timestamptz,
    boot_time     timestamptz,
    reboot_needed boolean
);
CREATE INDEX reboot_callbacks_expires ON reboot_callbacks (expires_at);

-- Per-server choice; no row means "follow the global setting".
CREATE TABLE reboot_callback_servers (
    server_id bigint PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
    mode      text NOT NULL CHECK (mode IN ('on','off'))
);

-- +goose Down
DROP TABLE reboot_callback_servers;
DROP TABLE reboot_callbacks;
