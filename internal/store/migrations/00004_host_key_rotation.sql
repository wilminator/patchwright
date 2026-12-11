-- 00004_host_key_rotation.sql: remember the SSH host key a server presented
-- when it did not match the pinned one (docs/maintenance/ssh-host-keys.md).
--
-- A mismatch still fails the job before any credential is sent. These
-- columns only let an admin see the new fingerprint, compare it with the
-- host's console, and accept exactly that key, instead of clearing the pin
-- and trusting whatever key the next connection happens to see.

--
-- The IP addresses are the ones the TCP connection actually reached, not
-- the configured address (which may be a DNS name). A new key from a new
-- IP is a much stronger hint of DNS spoofing or a replaced machine than a
-- new key from the same IP, so both are shown and audited.

-- +goose Up
ALTER TABLE servers
    ADD COLUMN host_key_ip           text NOT NULL DEFAULT '',  -- IP that presented the pinned key ('' = unknown, e.g. pinned before 00004)
    ADD COLUMN host_key_presented    text NOT NULL DEFAULT '',  -- mismatching fingerprint ('' = none)
    ADD COLUMN host_key_presented_ip text NOT NULL DEFAULT '',  -- IP that presented it
    ADD COLUMN host_key_mismatch_at  timestamptz;

-- +goose Down
ALTER TABLE servers
    DROP COLUMN host_key_mismatch_at,
    DROP COLUMN host_key_presented_ip,
    DROP COLUMN host_key_presented,
    DROP COLUMN host_key_ip;
