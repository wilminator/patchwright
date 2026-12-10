-- Agent management (internal/agentmgmt). Numbered 00500+ and tracked in
-- its own goose table, like the other feature packages.

-- +goose Up

-- One-time enrollment tokens. Only the SHA-256 of the token is stored, so
-- reading this table does not let anyone enroll a rogue agent.
CREATE TABLE agent_enrollment_tokens (
    hash        text PRIMARY KEY,
    server_id   bigint REFERENCES servers(id) ON DELETE CASCADE,
    created_by  text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    used_at     timestamptz,
    agent_id    text
);

-- The agent registry. Rows are never deleted: a removed agent keeps its
-- history (who it was, when it was revoked) for the audit trail.
CREATE TABLE agents (
    id              text PRIMARY KEY,
    server_id       bigint REFERENCES servers(id) ON DELETE SET NULL,
    hostname        text NOT NULL DEFAULT '',
    os              text NOT NULL DEFAULT '',
    arch            text NOT NULL DEFAULT '',
    version         text NOT NULL DEFAULT '',
    cert_serial     text NOT NULL DEFAULT '',
    cert_not_after  timestamptz,
    enrolled_at     timestamptz NOT NULL DEFAULT now(),
    last_seen_at    timestamptz,
    revoked_at      timestamptz,
    removed_at      timestamptz,
    status          text NOT NULL DEFAULT 'active'
                    CHECK (status IN ('active', 'stale', 'revoked', 'removed'))
);
CREATE INDEX agents_server_id_idx ON agents (server_id);
CREATE INDEX agents_status_idx ON agents (status);

-- Revoked certificate serials (hex). The gateway refuses these even if the
-- agent row were ever re-activated by mistake.
CREATE TABLE agent_revoked_certs (
    serial      text PRIMARY KEY,
    agent_id    text NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    revoked_at  timestamptz NOT NULL DEFAULT now(),
    reason      text NOT NULL DEFAULT ''
);

-- The gateway's CA. A single row (id = 1). The private key is sealed with
-- the vault (envelope encryption, like credentials); the certificate is
-- public and stored as plain PEM.
CREATE TABLE gateway_ca (
    id              smallint PRIMARY KEY CHECK (id = 1),
    cert_pem        text NOT NULL,
    key_ciphertext  bytea NOT NULL,
    key_wrapped     bytea NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE gateway_ca;
DROP TABLE agent_revoked_certs;
DROP TABLE agents;
DROP TABLE agent_enrollment_tokens;
