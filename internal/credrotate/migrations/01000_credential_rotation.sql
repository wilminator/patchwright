-- Automatic rotation of stored domain account passwords (internal/credrotate).
-- Numbered 01000+ and tracked in its own goose table.

-- +goose Up

-- One row per credential that has rotation set up. The password itself
-- stays in credentials (sealed by the vault); the new password waits in the
-- pending_* columns, also sealed, from before it is changed in AD until it
-- is checked with a real login and promoted. Nothing here can be read back
-- through the API.
CREATE TABLE credential_rotation (
    credential_id        bigint PRIMARY KEY REFERENCES credentials(id) ON DELETE CASCADE,
    auto_rotate          boolean NOT NULL DEFAULT false,
    interval_days        integer NOT NULL DEFAULT 30 CHECK (interval_days >= 1),
    rotate_on_submit     boolean NOT NULL DEFAULT true,
    ldap                 jsonb NOT NULL DEFAULT '{}',
    user_dn              text NOT NULL DEFAULT '',
    last_rotated_at      timestamptz,
    last_attempt_at      timestamptz,
    next_attempt_at      timestamptz,
    last_status          text NOT NULL DEFAULT 'never',
    last_message         text NOT NULL DEFAULT '',
    failures             integer NOT NULL DEFAULT 0,
    pending_ciphertext   bytea,
    pending_wrapped_key  bytea,
    pending_since        timestamptz,
    claimed_at           timestamptz,
    created_at           timestamptz NOT NULL DEFAULT now(),
    updated_at           timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX credential_rotation_due ON credential_rotation (next_attempt_at) WHERE next_attempt_at IS NOT NULL;

-- +goose Down
DROP TABLE credential_rotation;
