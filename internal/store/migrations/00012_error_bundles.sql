-- +goose Up
-- Server-side facts captured when a job fails (OS, transport, recent event
-- log entries), kept apart from jobs so job lists stay light.
CREATE TABLE job_diagnostics (
    job_id       bigint PRIMARY KEY REFERENCES jobs (id) ON DELETE CASCADE,
    collected_at timestamptz NOT NULL DEFAULT now(),
    data         jsonb NOT NULL
);

-- Bearer tokens for external programs. Only a SHA-256 of the token is
-- stored. A token acts as its owner, limited to the scopes it lists.
CREATE TABLE api_tokens (
    id           bigserial PRIMARY KEY,
    user_id      bigint NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name         text NOT NULL,
    token_hash   text NOT NULL UNIQUE,
    last_chars   text NOT NULL,
    scopes       text[] NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    last_used_at timestamptz
);
CREATE INDEX api_tokens_user_idx ON api_tokens (user_id);

-- +goose Down
DROP TABLE api_tokens;
DROP TABLE job_diagnostics;
