-- Group managed service accounts for patchwright-agent (internal/gmsa).
-- Numbered 00600+ and tracked in its own goose table.

-- +goose Up

-- One row per gMSA profile. The searchable/identity fields are columns;
-- the rest of the profile (LDAP settings, OUs, what was created) is JSON,
-- because only the Go code reads it. No secrets live here: the integration
-- account's password is a core credential, sealed by the vault.
CREATE TABLE gmsa_accounts (
    id             bigserial PRIMARY KEY,
    name           text NOT NULL UNIQUE,
    credential_id  bigint NOT NULL REFERENCES credentials(id) ON DELETE RESTRICT,
    state          text NOT NULL DEFAULT 'planned',
    data           jsonb NOT NULL DEFAULT '{}',
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now()
);

-- Computer accounts Patchwright put into a gMSA's hosts group. Teardown
-- and agent removal use it to undo exactly what we did. server_id goes
-- NULL if the server is deleted, so the AD membership can still be
-- cleaned up at teardown.
CREATE TABLE gmsa_members (
    gmsa_id      bigint NOT NULL REFERENCES gmsa_accounts(id) ON DELETE CASCADE,
    computer_dn  text NOT NULL,
    server_id    bigint REFERENCES servers(id) ON DELETE SET NULL,
    added_by     text NOT NULL DEFAULT '',
    added_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (gmsa_id, computer_dn)
);
CREATE INDEX gmsa_members_server ON gmsa_members (server_id);

-- +goose Down
DROP TABLE gmsa_members;
DROP TABLE gmsa_accounts;
