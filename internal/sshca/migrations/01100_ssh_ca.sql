-- Patchwright's SSH certificate authority (internal/sshca).
-- Numbered 01100+ and tracked in its own goose table.

-- +goose Up

-- One row per CA key. The private key is sealed by the vault (like every
-- other secret) and can never be read back through the API; a retired key
-- loses its ciphertext. States: pending (published to hosts, does not sign
-- yet), active (the one signing key), previous (still published so certs
-- and hosts that have not caught up keep working), retired.
CREATE TABLE ssh_ca_keys (
    id            bigserial PRIMARY KEY,
    public_key    text NOT NULL,
    fingerprint   text NOT NULL UNIQUE,
    state         text NOT NULL CHECK (state IN ('pending', 'active', 'previous', 'retired')),
    ciphertext    bytea,
    wrapped_key   bytea,
    created_at    timestamptz NOT NULL DEFAULT now(),
    activate_at   timestamptz,
    activated_at  timestamptz,
    retire_at     timestamptz,
    retired_at    timestamptz
);
-- At most one signing key.
CREATE UNIQUE INDEX ssh_ca_one_active ON ssh_ca_keys ((state)) WHERE state = 'active';
CREATE UNIQUE INDEX ssh_ca_one_pending ON ssh_ca_keys ((state)) WHERE state = 'pending';

CREATE TABLE ssh_ca_settings (
    id             integer PRIMARY KEY CHECK (id = 1),
    rotate_days    integer NOT NULL DEFAULT 90 CHECK (rotate_days >= 1),
    overlap_days   integer NOT NULL DEFAULT 7 CHECK (overlap_days >= 1),
    cert_minutes   integer NOT NULL DEFAULT 10 CHECK (cert_minutes BETWEEN 1 AND 1440),
    auto_rotate    boolean NOT NULL DEFAULT true,
    source_address text NOT NULL DEFAULT ''
);
INSERT INTO ssh_ca_settings (id) VALUES (1);

-- +goose Down
DROP TABLE ssh_ca_settings;
DROP TABLE ssh_ca_keys;
