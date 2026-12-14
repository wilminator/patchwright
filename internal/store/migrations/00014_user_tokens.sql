-- +goose Up
-- Device-code login for command-line tools: a tool asks for a code, the user
-- approves it in the browser (through the normal login, SSO included).
CREATE TABLE device_codes (
    id            bigserial PRIMARY KEY,
    device_hash   text NOT NULL UNIQUE,   -- SHA-256 of the secret the tool polls with
    user_code     text NOT NULL UNIQUE,   -- what the person types, e.g. WDJB-MJHT
    client_name   text NOT NULL,
    status        text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied')),
    user_id       bigint REFERENCES users (id) ON DELETE CASCADE,
    created_at    timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL,
    last_poll_at  timestamptz
);

-- A command-line login: a short-lived access token plus a renewable refresh
-- token. Only hashes are stored. prev_refresh_hash is the token just
-- replaced: seeing it again means a copy was stolen, and the session ends.
CREATE TABLE cli_sessions (
    id                  bigserial PRIMARY KEY,
    user_id             bigint NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    client_name         text NOT NULL,
    access_hash         text NOT NULL UNIQUE,
    access_expires_at   timestamptz NOT NULL,
    refresh_hash        text NOT NULL UNIQUE,
    prev_refresh_hash   text,
    created_at          timestamptz NOT NULL DEFAULT now(),
    last_used_at        timestamptz,
    refresh_expires_at  timestamptz NOT NULL,   -- slides with each refresh
    absolute_expires_at timestamptz NOT NULL    -- never extended
);
CREATE INDEX cli_sessions_user_idx ON cli_sessions (user_id);
CREATE INDEX cli_sessions_prev_idx ON cli_sessions (prev_refresh_hash);

-- +goose Down
DROP TABLE cli_sessions;
DROP TABLE device_codes;
